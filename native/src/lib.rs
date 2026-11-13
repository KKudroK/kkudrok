//! Validated capture reads and the existing four-level X64Memory contract.
//! No kernel layouts, offsets, process filters or evidence decisions live here.
use lru::LruCache;
use memmap2::{Mmap, MmapOptions};
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};
use std::fmt::Write;
use std::fs::File;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pyo3::create_exception!(_native, NativeError, PyException);
static READS: AtomicU64 = AtomicU64::new(0);
static TRANSLATIONS: AtomicU64 = AtomicU64::new(0);
static EVIDENCE: AtomicU64 = AtomicU64::new(0);
static RECORDS: AtomicU64 = AtomicU64::new(0);
static IMAGES: AtomicU64 = AtomicU64::new(0);
const MASK: u64 = (1 << 48) - 1;
const PHYS_MASK: u64 = ((1 << 52) - 1) & !4095;
type Result<T> = std::result::Result<T, String>;
type RangeInput = (u64, u64, String, Option<u64>);
type EvidenceData = (Vec<u8>, Vec<Span>, String);

fn pyerr(message: String) -> PyErr {
    NativeError::new_err(message)
}

#[derive(Clone)]
struct Range {
    start: u64,
    end: u64,
    status: String,
    offset: Option<u64>,
}

struct Image {
    map: Mmap,
    ranges: Vec<Range>,
}

#[derive(Clone)]
struct Span {
    address: u64,
    length: u64,
    status: String,
    offset: Option<u64>,
}
impl Span {
    fn dict<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        d.set_item("physical_address", format!("{:#x}", self.address))?;
        d.set_item("bytes", self.length)?;
        d.set_item("status", &self.status)?;
        d.set_item("file_offset", self.offset.map(|v| format!("{v:#x}")))?;
        Ok(d)
    }
    fn unavailable(&self) -> String {
        let offset = self
            .offset
            .map(|v| format!("'{v:#x}'"))
            .unwrap_or("None".into());
        format!("Physical data unavailable: {{'physical_address': '{:#x}', 'bytes': {}, 'status': '{}', 'file_offset': {}}}",
                self.address, self.length, self.status, offset)
    }
}

impl Image {
    fn new(path: PathBuf, input: Vec<RangeInput>) -> Result<Self> {
        let file = File::open(path).map_err(|e| e.to_string())?;
        let len = file.metadata().map_err(|e| e.to_string())?.len();
        if len == 0 {
            return Err("Empty LiME image".into());
        }
        let mut ranges = Vec::with_capacity(input.len());
        let mut previous = 0;
        for (start, end, status, offset) in input {
            if start < previous
                || start >= end
                || !matches!(
                    status.as_str(),
                    "selected" | "policy_excluded" | "unsafe_pfn" | "unmapped" | "unprocessed"
                )
            {
                return Err("Invalid native coverage index".into());
            }
            if status == "selected" {
                let base = offset.ok_or("Missing selected payload offset")?;
                if base.checked_add(end - start).is_none_or(|stop| stop > len) {
                    return Err("Selected payload exceeds image".into());
                }
            } else if offset.is_some() {
                return Err("Omitted range has payload offset".into());
            }
            ranges.push(Range {
                start,
                end,
                status,
                offset,
            });
            previous = end;
        }
        // SAFETY: read-only input mapping, never exported as a pointer or borrowed
        // Python buffer. The caller owns an immutable validated capture and checks
        // input hashes again after analysis (same rule as the Python mmap reader).
        let map = unsafe { MmapOptions::new().map(&file) }.map_err(|e| e.to_string())?;
        IMAGES.fetch_add(1, Ordering::Relaxed);
        Ok(Self { map, ranges })
    }
    fn spans(&self, mut address: u64, size: u64) -> Result<Vec<Span>> {
        let end = address.checked_add(size).ok_or("Physical read overflow")?;
        let mut spans = Vec::new();
        let mut index = self.ranges.partition_point(|r| r.start <= address);
        if index > 0 && address < self.ranges[index - 1].end {
            index -= 1;
        }
        while address < end {
            let range = self.ranges.get(index);
            if let Some(r) = range.filter(|r| r.start <= address && address < r.end) {
                let stop = end.min(r.end);
                spans.push(Span {
                    address,
                    length: stop - address,
                    status: r.status.clone(),
                    offset: r.offset.map(|o| o + address - r.start),
                });
                address = stop;
                index += 1;
            } else {
                let stop = range.map_or(end, |r| end.min(r.start));
                spans.push(Span {
                    address,
                    length: stop - address,
                    status: "outside_recorded_ram".into(),
                    offset: None,
                });
                address = stop;
            }
        }
        Ok(spans)
    }
    fn read(&self, address: u64, size: usize) -> Result<Vec<u8>> {
        if size > 256 * 1024 * 1024 {
            return Err("Unbounded physical read".into());
        }
        let spans = self.spans(address, size as u64)?;
        let mut output = Vec::with_capacity(size);
        for span in spans {
            if span.status != "selected" {
                return Err(span.unavailable());
            }
            let start = span.offset.ok_or("Missing selected payload offset")? as usize;
            let stop = start
                .checked_add(span.length as usize)
                .ok_or("Physical read overflow")?;
            let bytes = self.map.get(start..stop).ok_or("Truncated image")?;
            output.extend_from_slice(bytes);
        }
        READS.fetch_add(1, Ordering::Relaxed);
        Ok(output)
    }
}

#[pyclass(module = "memory_analyzer._native")]
struct Capture {
    image: Arc<Image>,
}
#[pymethods]
impl Capture {
    #[new]
    fn new(path: PathBuf, ranges: Vec<RangeInput>) -> PyResult<Self> {
        Ok(Self {
            image: Arc::new(Image::new(path, ranges).map_err(pyerr)?),
        })
    }
    fn read<'py>(
        &self,
        py: Python<'py>,
        address: u64,
        size: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &self.image.read(address, size).map_err(pyerr)?,
        ))
    }
    fn spans<'py>(&self, py: Python<'py>, address: u64, size: u64) -> PyResult<Bound<'py, PyList>> {
        spans_list(py, self.image.spans(address, size).map_err(pyerr)?)
    }
    fn read_file<'py>(
        &self,
        py: Python<'py>,
        offset: usize,
        size: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let end = offset
            .checked_add(size)
            .ok_or_else(|| pyerr("Truncated image".into()))?;
        let bytes = self
            .image
            .map
            .get(offset..end)
            .ok_or_else(|| pyerr("Truncated image".into()))?;
        READS.fetch_add(1, Ordering::Relaxed);
        Ok(PyBytes::new(py, bytes))
    }
    fn scan_u64_slots(
        &self,
        phys_start: u64,
        phys_end: u64,
        min_va: u64,
        max_va: u64,
        limit: usize,
    ) -> PyResult<Vec<(u64, u64)>> {
        if phys_end <= phys_start || min_va > max_va {
            return Ok(Vec::new());
        }
        let mut matches = Vec::new();
        let cap = limit.min(1_000_000);
        for span in self
            .image
            .spans(phys_start, phys_end - phys_start)
            .map_err(pyerr)?
        {
            if span.status != "selected" {
                continue;
            }
            let Some(off) = span.offset else {
                continue;
            };
            let start = off as usize;
            let len = span.length as usize;
            let Some(slice) = self.image.map.get(start..start + len) else {
                continue;
            };
            let align = (8 - (span.address & 7)) & 7;
            let mut pos = align as usize;
            while pos + 8 <= slice.len() {
                let val = u64::from_le_bytes(slice[pos..pos + 8].try_into().unwrap());
                if val >= min_va && val <= max_va {
                    matches.push((span.address + pos as u64, val));
                    if matches.len() >= cap {
                        return Ok(matches);
                    }
                }
                pos += 8;
            }
        }
        Ok(matches)
    }
}
fn spans_list(py: Python<'_>, spans: Vec<Span>) -> PyResult<Bound<'_, PyList>> {
    let result = PyList::empty(py);
    for span in spans {
        result.append(span.dict(py)?)?;
    }
    Ok(result)
}

#[pyclass(module = "memory_analyzer._native")]
struct X64Reader {
    image: Arc<Image>,
    root: u64,
    levels: u8,
    pages: LruCache<u64, Vec<u8>>,
    translations: LruCache<u64, u64>,
}
impl X64Reader {
    fn page(&mut self, address: u64) -> Result<&[u8]> {
        if !self.pages.contains(&address) {
            let data = self.image.read(address, 4096)?;
            if data.len() != 4096 {
                return Err("Truncated physical page".into());
            }
            self.pages.put(address, data);
        }
        Ok(self
            .pages
            .get(&address)
            .ok_or("Physical page cache missing")?)
    }
    fn translate_inner(&mut self, address: u64) -> Result<u64> {
        let va = if self.levels == 5 {
            if address > ((1u64 << 56) - 1) && address < 0xff00_0000_0000_0000 {
                return Err("Non-canonical/unsupported 5-level virtual address".into());
            }
            address & ((1u64 << 57) - 1)
        } else {
            if address > MASK && address < 0xffff800000000000 {
                return Err("Non-canonical/unsupported virtual address".into());
            }
            address & MASK
        };
        TRANSLATIONS.fetch_add(1, Ordering::Relaxed);
        let vpn = va >> 12;
        if let Some(base) = self.translations.get(&vpn) {
            return Ok(base + (va & 4095));
        }
        let mut table = self.root;
        let shifts: &[u8] = if self.levels == 5 {
            &[48, 39, 30, 21, 12]
        } else {
            &[39, 30, 21, 12]
        };
        for &shift in shifts {
            let offset = (((va >> shift) & 511) * 8) as usize;
            let entry = u64::from_le_bytes(
                self.page(table)?[offset..offset + 8]
                    .try_into()
                    .map_err(|_| "Truncated physical page")?,
            );
            if entry & 1 == 0 {
                return Err(format!(
                    "Page-table entry not present at virtual {address:#x} level {shift}"
                ));
            }
            let large = (shift == 30 || shift == 21) && entry & 128 != 0;
            if shift > 30 && entry & 128 != 0 {
                return Err("Invalid upper-level large-page flag".into());
            }
            if large || shift == 12 {
                if large && entry & (((1u64 << shift) - 1) & !8191) != 0 {
                    return Err("Reserved bits set in large-page address".into());
                }
                let mask = ((1u64 << 52) - 1) & !((1u64 << shift) - 1);
                let physical = (entry & mask) + (va & ((1u64 << shift) - 1));
                self.translations.put(vpn, physical & !4095);
                return Ok(physical);
            }
            table = entry & PHYS_MASK;
        }
        Err("Incomplete page-table walk".into())
    }
    fn check_read(address: u64, size: usize) -> Result<()> {
        if size > 256 * 1024 * 1024 {
            return Err("Unbounded virtual read".into());
        }
        if (address as u128) + (size as u128) > (1u128 << 64) {
            return Err("Virtual read overflow".into());
        }
        Ok(())
    }
    fn read_inner(&mut self, mut address: u64, mut size: usize) -> Result<Vec<u8>> {
        Self::check_read(address, size)?;
        let mut bytes = Vec::with_capacity(size);
        while size > 0 {
            let take = size.min(4096 - (address & 4095) as usize);
            let pa = self.translate_inner(address)?;
            let offset = (pa & 4095) as usize;
            bytes.extend_from_slice(&self.page(pa & !4095)?[offset..offset + take]);
            size -= take;
            address = address.wrapping_add(take as u64);
        }
        Ok(bytes)
    }
    fn evidence_spans(&mut self, mut address: u64, mut size: usize) -> Result<Vec<Span>> {
        let mut spans = Vec::new();
        while size > 0 {
            let take = size.min(4096 - (address & 4095) as usize);
            let pa = self.translate_inner(address)?;
            // Keep original page boundaries, even for contiguous physical spans.
            spans.extend(self.image.spans(pa, take as u64)?);
            size -= take;
            address = address.wrapping_add(take as u64);
        }
        Ok(spans)
    }

    fn evidence_data<'py>(
        &mut self,
        py: Python<'py>,
        address: u64,
        size: usize,
    ) -> PyResult<(Bound<'py, PyDict>, Option<EvidenceData>)> {
        if size > 4096 {
            return Err(pyerr("Evidence read exceeds bound".into()));
        }
        EVIDENCE.fetch_add(1, Ordering::Relaxed);
        let result = PyDict::new(py);
        result.set_item("kernel_address", format!("{address:#x}"))?;
        result.set_item("bytes", size)?;
        let bytes = match self.read_inner(address, size) {
            Ok(bytes) => bytes,
            Err(e) => {
                result.set_item("error", e)?;
                return Ok((result, None));
            }
        };
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut hex = String::with_capacity(bytes.len() * 2);
        for b in &bytes {
            hex.push(HEX[(b >> 4) as usize] as char);
            hex.push(HEX[(b & 15) as usize] as char);
        }
        result.set_item("raw_hex", &hex)?;
        let spans = match self.evidence_spans(address, size) {
            Ok(spans) => spans,
            Err(e) => {
                result.set_item("error", e)?;
                return Ok((result, None));
            }
        };
        let list = PyList::empty(py);
        for span in &spans {
            list.append(span.dict(py)?)?;
        }
        result.set_item("physical_spans", list)?;
        Ok((result, Some((bytes, spans, hex))))
    }
}
#[pymethods]
impl X64Reader {
    #[new]
    #[pyo3(signature = (capture, root, levels = 4))]
    fn new(capture: &Capture, root: u64, levels: u8) -> PyResult<Self> {
        if root == 0 || root >= 1 << 52 || root % 4096 != 0 {
            return Err(pyerr("Invalid page-table root".into()));
        }
        if levels != 4 && levels != 5 {
            return Err(pyerr("Unsupported page-table depth".into()));
        }
        Ok(Self {
            image: capture.image.clone(),
            root,
            levels,
            pages: LruCache::new(NonZeroUsize::new(2048).unwrap()),
            translations: LruCache::new(NonZeroUsize::new(16384).unwrap()),
        })
    }
    fn translate(&mut self, address: u64) -> PyResult<u64> {
        self.translate_inner(address).map_err(pyerr)
    }
    fn physical_page<'py>(
        &mut self,
        py: Python<'py>,
        address: u64,
    ) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, self.page(address).map_err(pyerr)?))
    }
    fn read<'py>(
        &mut self,
        py: Python<'py>,
        address: u64,
        size: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &self.read_inner(address, size).map_err(pyerr)?,
        ))
    }
    fn evidence<'py>(
        &mut self,
        py: Python<'py>,
        address: u64,
        size: usize,
    ) -> PyResult<Bound<'py, PyDict>> {
        Ok(self.evidence_data(py, address, size)?.0)
    }

    fn evidence_record<'py>(
        &mut self,
        py: Python<'py>,
        address: u64,
        size: usize,
        id: u64,
    ) -> PyResult<(Bound<'py, PyDict>, Option<String>)> {
        let (result, data) = self.evidence_data(py, address, size)?;
        let Some((bytes, spans, hex)) = data else {
            // The Python caller preserves the existing unavailable-evidence error.
            return Ok((result, None));
        };
        let mut consumed = 0;
        for span in &spans {
            if span.status != "selected" {
                return Err(pyerr("Attempt to read omitted physical bytes".into()));
            }
            let start = span
                .offset
                .ok_or_else(|| pyerr("Missing selected payload offset".into()))?
                as usize;
            let stop = start
                .checked_add(span.length as usize)
                .ok_or_else(|| pyerr("Truncated image".into()))?;
            // Independently compare mmap bytes with the cached virtual read.
            // This check must remain even when both values usually match.
            let raw = self
                .image
                .map
                .get(start..stop)
                .ok_or_else(|| pyerr("Truncated image".into()))?;
            READS.fetch_add(1, Ordering::Relaxed);
            let next = consumed + raw.len();
            if bytes.get(consumed..next) != Some(raw) {
                return Err(pyerr("Virtual/physical evidence mismatch".into()));
            }
            consumed = next;
        }
        if consumed != bytes.len() {
            return Err(pyerr("Virtual/physical evidence mismatch".into()));
        }
        result.set_item("id", id)?;
        // Fixed schema: only validated hex addresses, integers and the literal
        // status selected. No arbitrary text or user-provided JSON is serialized.
        let mut line = format!("{{\"kernel_address\":\"{address:#x}\",\"bytes\":{size},\"raw_hex\":\"{hex}\",\"physical_spans\":[");
        for (index, span) in spans.iter().enumerate() {
            if index > 0 {
                line.push(',');
            }
            write!(&mut line, "{{\"physical_address\":\"{:#x}\",\"bytes\":{},\"status\":\"selected\",\"file_offset\":\"{:#x}\"}}",
                   span.address, span.length, span.offset.unwrap())
                .map_err(|e| pyerr(e.to_string()))?;
        }
        writeln!(&mut line, "],\"id\":{id}}}").map_err(|e| pyerr(e.to_string()))?;
        RECORDS.fetch_add(1, Ordering::Relaxed);
        Ok((result, Some(line)))
    }
    fn clear(&mut self) {
        self.pages.clear();
        self.translations.clear();
    }
}

#[pyfunction]
fn statistics() -> (u64, u64, u64, u64, u64) {
    (
        IMAGES.load(Ordering::Relaxed),
        READS.load(Ordering::Relaxed),
        TRANSLATIONS.load(Ordering::Relaxed),
        EVIDENCE.load(Ordering::Relaxed),
        RECORDS.load(Ordering::Relaxed),
    )
}
#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("ABI_VERSION", 2)?;
    m.add("OPTIMIZED", !cfg!(debug_assertions))?;
    m.add("VERSION", env!("CARGO_PKG_VERSION"))?;
    m.add("NativeError", m.py().get_type::<NativeError>())?;
    m.add_class::<Capture>()?;
    m.add_class::<X64Reader>()?;
    m.add_function(wrap_pyfunction!(statistics, m)?)?;
    Ok(())
}
