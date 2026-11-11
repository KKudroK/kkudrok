from __future__ import annotations
from collections import Counter, deque
from dataclasses import dataclass
import hashlib
import hmac
import re
import struct

from kernel_analyzer.common.capture import EvidenceError, require
from kernel_analyzer.network.socket_queues import parse_packet

HEADER = re.compile(rb'[\x14-\x17]\x03\x03')


MAX_RECORD = 18437


MASK64 = (1 << 64) - 1


def digest(data):
    return hashlib.sha256(data).hexdigest()


@dataclass
class TrafficKey:
    identifier: str
    socket: str
    key: bytes
    salt: bytes
    initial_iv: int
    initial_sequence: int
    version: int = 0x303
    current_sequence: int | None = None


class TLSInspector:
    def __init__(self, probe):
        self.p = probe
        self.b = probe.b
        self.proof = []

    def read(self, kind, address, member, array=False, secret=False):
        at, spec = self.p.address(kind, address, member)
        bit = spec if spec['kind'] == 'bitfield' else None
        if bit:
            spec = bit['type']
        if array:
            require(spec['kind'] == 'array' and spec['subtype']['kind'] == 'base'
                    and self.p.bases[spec['subtype']['name']]['size'] == 1,
                    'Expected a byte array: ' + kind + '.' + member)
            size = spec['count']
        else:
            require(spec['kind'] in ('pointer', 'base'), 'Expected scalar field')
            size = 8 if spec['kind'] == 'pointer' else self.p.bases[spec['name']]['size']
        require(0 < size <= 256, 'Unbounded TLS field')
        raw = self.b.layer.read(at, size, pad=False)
        evidence = self.b.evidence_at(at, size)
        # The general evidence reader includes raw_hex, which must be redacted
        # for keys. Offsets still permit independent verification in the dump.
        if secret:
            evidence.pop('raw_hex', None)
            evidence.update(redacted=True, sha256=digest(raw))
        self.proof.append({'field': kind + '.' + member, **evidence})
        if array:
            return raw
        value = int.from_bytes(raw, 'little')
        return (value >> bit['bit_position']) & ((1 << bit['bit_length']) - 1) if bit else value

    def byte_storage(self, kind, address, member, size, exact=False):
        """Older vendor kernels allocate cipher IV/sequence arrays separately."""
        _, spec = self.p.address(kind, address, member)
        if spec['kind'] == 'array':
            raw = self.read(kind, address, member, array=True)
            require(len(raw) == size if exact else len(raw) >= size,
                    'Invalid active TLS byte storage length')
            return raw[:size]
        require(spec['kind'] == 'pointer' and spec['subtype']['kind'] == 'base'
                and self.p.bases[spec['subtype']['name']]['size'] == 1,
                'Expected bounded TLS byte pointer or array')
        pointer = self.read(kind, address, member)
        require(pointer >= 0xffff800000000000 and 0 < size <= 16,
                'Invalid TLS byte storage pointer/length')
        raw = self.b.layer.read(pointer, size, pad=False)
        require(len(raw) == size, 'Short TLS byte storage read')
        self.proof.append({'field': kind+'.'+member+' pointed bytes',
                           **self.b.evidence_at(pointer, size)})
        return raw

    def inspect(self, socket):
        row = {'socket': socket.get('sock_address'), 'status': 'unreadable', 'directions': [], 'errors': []}
        keys = []
        start = len(self.proof)
        try:
            sk = int(socket['sock_address'], 16)
            require(socket.get('protocol') == 6, 'TCP socket required')
            ops = self.read('inet_connection_sock', sk, 'icsk_ulp_ops')
            ctx = self.read('inet_connection_sock', sk, 'icsk_ulp_data')
            row.update(ulp_ops=hex(ops), tls_context=hex(ctx))
            if not ops:
                require(not ctx, 'ULP data exists without ULP operations')
                row['status'] = 'no_ktls_context'
                return row, keys
            name = self.read('tcp_ulp_ops', ops, 'name', array=True).split(b'\0')[0]
            row['ulp_name'] = name.decode('ascii', errors='replace')
            if name != b'tls':
                row['status'] = 'other_ulp'
                return row, keys
            require(ctx and self.b.norm(self.read('tls_context', ctx, 'sk')) == self.b.norm(sk),
                    'TLS context socket back pointer mismatch')
            row['status'] = 'ktls_context_verified'
            for direction, config, field in [('tx', 'tx_conf', 'crypto_send'), ('rx', 'rx_conf', 'crypto_recv')]:
                d = {'direction': direction, 'status': 'unreadable'}
                row['directions'].append(d)
                try:
                    mode = self.read('tls_context', ctx, config)
                    d['configuration'] = mode
                    if mode != 1:
                        d['status'] = 'not_enabled' if mode == 0 else 'offload_not_supported'
                        continue
                    at = self.p.address('tls_context', ctx, field)[0]
                    version = self.read('tls_crypto_info', at, 'version')
                    cipher = self.read('tls_crypto_info', at, 'cipher_type')
                    d.update(version=hex(version), cipher=cipher)
                    if version not in (0x303, 0x304) or cipher not in (51, 52):
                        d['status'] = 'unsupported_version_or_cipher'
                        continue
                    kind = 'tls12_crypto_info_aes_gcm_' + ('128' if cipher == 51 else '256')
                    key = self.read(kind, at, 'key', array=True, secret=True)
                    salt = self.read(kind, at, 'salt', array=True)
                    iv = self.read(kind, at, 'iv', array=True)
                    seq = self.read(kind, at, 'rec_seq', array=True)
                    require(len(key) == (16 if cipher == 51 else 32) and len(salt) == 4
                            and len(iv) == len(seq) == 8, 'Invalid AES-GCM layout')
                    d.update(key_sha256=digest(key), key_bytes=len(key), salt_hex=salt.hex(),
                             initial_iv_hex=iv.hex(), initial_sequence=int.from_bytes(seq, 'big'))
                    if direction == 'rx':
                        d['status'] = 'key_present_rx_sequence_recovery_not_supported'
                        continue
                    identifier = socket['sock_address'] + '-tx'
                    current_sequence = None
                    if version == 0x304:
                        # TLS 1.3 has no explicit record nonce. Read the live
                        # sequence counter and independently cross-check its
                        # unchanged base nonce against the installed key epoch.
                        active = self.p.address('tls_context', ctx, 'tx')[0]
                        active_iv = self.byte_storage('cipher_context', active, 'iv', 12)
                        active_seq = self.byte_storage('cipher_context', active, 'rec_seq', 8, exact=True)
                        require(len(active_iv) >= 12 and active_iv[:12] == salt + iv,
                                'TLS 1.3 active nonce differs from installed key epoch')
                        require(len(active_seq) == 8, 'Invalid active TLS sequence layout')
                        current_sequence = int.from_bytes(active_seq, 'big')
                        require(current_sequence >= int.from_bytes(seq, 'big'),
                                'TLS sequence wrapped or key epoch changed')
                        d.update(current_sequence=current_sequence,
                                 sequence_search='current_then_back_to_initial; global authentication budget')
                    d.update(status='usable_tx_key', key_id=identifier,
                             sequence_method=('linux_ktls_tx_initial_explicit_iv_relation_then_AEAD_verification'
                                              if version == 0x303 else
                                              'linux_ktls_tls13_base_nonce_xor_sequence_then_AEAD_verification'))
                    keys.append(TrafficKey(identifier, socket['sock_address'], key, salt,
                                           int.from_bytes(iv, 'big'), int.from_bytes(seq, 'big'),
                                           version, current_sequence))
                except Exception as exc:
                    d.update(status='unreadable', error=type(exc).__name__ + ': ' + str(exc))
        except Exception as exc:
            row['errors'].append(type(exc).__name__ + ': ' + str(exc))
        finally:
            row['evidence'] = self.proof[start:]
        return row, keys


def record_candidates(data):
    """Header-shaped candidates, never automatically classified as proven TLS."""
    for match in HEADER.finditer(data):
        at = match.start()
        if at + 5 > len(data):
            continue
        size = int.from_bytes(data[at + 3:at + 5], 'big')
        if not 0 < size <= MAX_RECORD - 5:
            continue
        if at + 5 + size <= len(data):
            yield at, data[at:at + 5 + size]


class InvalidTag(EvidenceError):
    """Authentication failed; no plaintext may be returned."""


def aes_xtime(value):
    return ((value << 1) ^ (0x11b if value & 128 else 0)) & 255


def aes_sbox():
    # Generate FIPS 197 SubBytes using inversion in GF(2^8) and its affine map.
    def multiply(a, b):
        result = 0
        for _ in range(8):
            if b & 1:
                result ^= a
            a, b = aes_xtime(a), b >> 1
        return result
    table = []
    for value in range(256):
        inverse, base, exponent = 1, value, 254
        while exponent:
            if exponent & 1:
                inverse = multiply(inverse, base)
            base, exponent = multiply(base, base), exponent >> 1
        result = inverse ^ 0x63
        for shift in (1, 2, 3, 4):
            result ^= ((inverse << shift) | (inverse >> (8 - shift))) & 255
        table.append(result)
    return tuple(table)


AES_SBOX = aes_sbox()


class AESGCM:
    """Offline AES-128/256-GCM record verifier using only Python integers.

    FIPS 197 key expansion/block transform; SP 800-38D GHASH and GCTR.
    Restricted to TLS's 96-bit nonce and 128-bit tag. Authenticate before CTR.
    This implementation is not constant-time and is not a live TLS engine.
    """
    def __init__(self, key):
        require(isinstance(key, bytes) and len(key) in (16, 32), 'AES requires a 128- or 256-bit key')
        nk, rounds = len(key) // 4, len(key) // 4 + 6
        words = [list(key[i:i+4]) for i in range(0, len(key), 4)]
        rcon = 1
        for i in range(nk, 4 * (rounds + 1)):
            temp = words[-1][:]
            if i % nk == 0:
                temp = [AES_SBOX[b] for b in temp[1:] + temp[:1]]
                temp[0] ^= rcon
                rcon = aes_xtime(rcon)
            elif nk == 8 and i % nk == 4:
                temp = [AES_SBOX[b] for b in temp]
            words.append([a ^ b for a, b in zip(words[i - nk], temp)])
        self.keys = [sum(words[i:i+4], []) for i in range(0, len(words), 4)]
        h = int.from_bytes(self.block(bytes(16)), 'big')
        # Multiplication by H is linear. Precompute each byte position to keep
        # retained-memory scans practical while preserving the exact field math.
        powers = []
        for _ in range(128):
            powers.append(h)
            h = (h >> 1) ^ (0xe1000000000000000000000000000000 if h & 1 else 0)
        tables = []
        for position in range(16):
            table = [0] * 256
            for value in range(1, 256):
                low = value & -value
                table[value] = table[value ^ low] ^ powers[position * 8 + 7 - (low.bit_length() - 1)]
            tables.append(table)
        self.hash_tables = tables

    def block(self, block):
        require(len(block) == 16, 'AES block must be 16 bytes')
        state = [x ^ y for x, y in zip(block, self.keys[0])]
        for index, key in enumerate(self.keys[1:], 1):
            state = [AES_SBOX[state[4 * ((column + row) % 4) + row]]
                     for column in range(4) for row in range(4)]
            if index != len(self.keys) - 1:
                for offset in range(0, 16, 4):
                    a, b, c, d = state[offset:offset+4]
                    total = a ^ b ^ c ^ d
                    state[offset:offset+4] = [a ^ total ^ aes_xtime(a ^ b),
                                             b ^ total ^ aes_xtime(b ^ c),
                                             c ^ total ^ aes_xtime(c ^ d),
                                             d ^ total ^ aes_xtime(d ^ a)]
            state = [x ^ y for x, y in zip(state, key)]
        return bytes(state)

    def ghash(self, aad, ciphertext):
        value = 0
        def update(block):
            nonlocal value
            values = (value ^ int.from_bytes(block, 'big')).to_bytes(16, 'big')
            value = 0
            for table, byte in zip(self.hash_tables, values):
                value ^= table[byte]
        for data in (aad, ciphertext):
            for offset in range(0, len(data), 16):
                update(data[offset:offset+16].ljust(16, b'\0'))
        update(struct.pack('>QQ', len(aad) * 8, len(ciphertext) * 8))
        return value.to_bytes(16, 'big')

    def decrypt(self, nonce, data, aad):
        require(isinstance(nonce, bytes) and len(nonce) == 12, 'Only a 96-bit GCM nonce is supported')
        require(isinstance(data, bytes) and 16 <= len(data) <= 16640, 'Invalid TLS ciphertext/tag length')
        require(isinstance(aad, bytes) and len(aad) <= 1024, 'Invalid/unbounded GCM AAD')
        ciphertext, tag = data[:-16], data[-16:]
        mask = self.block(nonce + b'\0\0\0\1')
        # TLS 1.3 sequence trials share ciphertext/AAD. GHASH is independent
        # of the nonce; cache one immutable record per key to avoid repeating
        # a full payload hash for each authentication attempt.
        auth_input = (data, aad)
        if getattr(self, '_auth_input', None) != auth_input:
            self._auth_input = auth_input
            self._auth_hash = self.ghash(aad, ciphertext)
        expected = bytes(a ^ b for a, b in zip(mask, self._auth_hash))
        if not hmac.compare_digest(tag, expected):
            raise InvalidTag('AES-GCM authentication failed')
        output = bytearray()
        for offset in range(0, len(ciphertext), 16):
            stream = self.block(nonce + (2 + offset // 16).to_bytes(4, 'big'))
            output.extend(a ^ b for a, b in zip(ciphertext[offset:offset+16], stream))
        return bytes(output)


def record_sequences(raw, state):
    if state.version == 0x304:
        require(state.current_sequence is not None and
                0 <= state.initial_sequence <= state.current_sequence <= MASK64,
                'Missing/inconsistent TLS 1.3 sequence context')
        # Include the current counter for an in-flight record in a non-atomic
        # capture. Every candidate still needs its own successful AEAD tag.
        yield from range(state.current_sequence, state.initial_sequence - 1, -1)
    else:
        require(len(raw) >= 29, 'Incomplete TLS 1.2 record')
        yield (state.initial_sequence + int.from_bytes(raw[5:13], 'big') - state.initial_iv) & MASK64


def tls13_content(inner):
    end = len(inner)
    while end and inner[end - 1] == 0:
        end -= 1
    require(end and inner[end - 1] in (20, 21, 22, 23), 'Invalid authenticated TLS 1.3 inner content type')
    require(end - 1 <= 16384, 'TLS 1.3 application fragment exceeds record limit')
    return inner[:end - 1], inner[end - 1], len(inner) - end


def decrypt_record(raw, state, aes=None, sequence=None):
    if state.version == 0x304:
        require(len(raw) >= 22 and raw[:3] == b'\x17\x03\x03', 'Unsupported TLS 1.3 outer record')
        size = int.from_bytes(raw[3:5], 'big')
        require(size == len(raw) - 5 and 17 <= size <= 16640, 'Incomplete or invalid TLS 1.3 record')
        require(type(sequence) is int and 0 <= sequence <= MASK64, 'TLS 1.3 record sequence required')
        base_nonce = state.salt + state.initial_iv.to_bytes(8, 'big')
        nonce = (int.from_bytes(base_nonce, 'big') ^ sequence).to_bytes(12, 'big')
        inner = (aes or AESGCM(state.key)).decrypt(nonce, raw[5:], raw[:5])
        return sequence, inner
    require(len(raw) >= 29 and raw[:3] in (b'\x14\x03\x03', b'\x15\x03\x03',
                                          b'\x16\x03\x03', b'\x17\x03\x03'), 'Unsupported record')
    size = int.from_bytes(raw[3:5], 'big')
    require(size == len(raw) - 5 and 24 <= size <= 16408, 'Incomplete or invalid TLS 1.2 GCM record')
    explicit = raw[5:13]
    sequence = (state.initial_sequence + int.from_bytes(explicit, 'big') - state.initial_iv) & MASK64
    nonce = state.salt + explicit
    aad = sequence.to_bytes(8, 'big') + raw[:3] + (size - 24).to_bytes(2, 'big')
    plaintext = (aes or AESGCM(state.key)).decrypt(nonce, raw[13:], aad)
    return sequence, plaintext


def physical_chunks(case, max_bytes):
    """Only physical adjacency permits carrying a record across LiME ranges."""
    tail, previous_end, scanned = b'', None, 0
    with case.image.open('rb') as stream:
        for r in case.ranges:
            if r.status != 'selected':
                tail, previous_end = b'', None
                continue
            if scanned >= max_bytes:
                break
            if previous_end != r.start:
                tail = b''
            amount = min(r.end - r.start, max_bytes - scanned)
            stream.seek(r.header_offset + 32)
            fresh = stream.read(amount)
            require(len(fresh) == amount, 'Dump truncated after validation')
            data = tail + fresh
            yield r.start - len(tail), data, len(tail), len(fresh)
            tail = data[-(MAX_RECORD - 1):]
            previous_end = r.start + amount
            scanned += amount


def nearby_packet(case, base, data, at, record_length):
    """Corroborate nearby IPv4/TCP envelopes, not arbitrary TLS header shapes.

    This bounded lookback is not a general packet carver or TCP reassembler.
    Absence of an envelope here is not evidence that the record is invalid.
    """
    for start in range(max(0, at - 256), at - 39):
        if not 0x45 <= data[start] <= 0x4f or data[start + 9] != 6:
            continue
        length = int.from_bytes(data[start+2:start+4], 'big')
        if not at + record_length <= start + length or length > 65535:
            continue
        try:
            raw = case.read_physical(base + start, length)
            parsed = parse_packet(raw)
            if at < start + parsed['payload_offset']:
                continue
            return {**parsed, 'physical_address': hex(base+start), 'packet_bytes': length,
                    'packet_sha256': digest(raw), 'record_payload_offset': at-start-parsed['payload_offset'],
                    'ip_checksum_valid': True, 'tcp_checksum_valid': True,
                    'spans': case.spans(base+start, length)}
        except (EvidenceError, ValueError, IndexError):
            continue
    return None


class TLSRecovery:
    def __init__(self, case, output, keys, max_candidates=100000, max_attempts=200000,
                 max_records=10000):
        self.case, self.output, self.keys = case, output, keys
        self.max_candidates, self.max_attempts, self.max_records = max_candidates, max_attempts, max_records
        self.stats = Counter()
        self.records, self.candidates, self.issues = {}, {}, []
        self.seen = set()
        self.aes = {}
        self.crypto_available = True
        self.invalid_tag = InvalidTag
        self.aes = {k.identifier: AESGCM(k.key) for k in keys}

    def bounded_location(self, item, location):
        # Cap retained duplicate locations, while retaining their actual count.
        item['occurrences'] = item.get('occurrences', 0) + 1
        if len(item['sources']) < 16:
            item['sources'].append(location)
        if location.get('packet'):
            item['packet'] = location['packet']
        if location.get('kind') != 'physical_carve' or location.get('packet'):
            item['network_context_present'] = True

    def consume(self, raw, location):
        sha = digest(raw)
        if sha in self.seen:
            for item in self.records.values():
                if item['ciphertext_sha256'] == sha:
                    self.bounded_location(item, location)
            if sha in self.candidates:
                self.bounded_location(self.candidates[sha], location)
            elif (location.get('kind') != 'physical_carve' or location.get('packet')) and not any(
                    item['ciphertext_sha256'] == sha for item in self.records.values()):
                # A raw copy may have been omitted before a later packet copy
                # supplies provenance. Preserve the stronger observation.
                self.save_candidate(raw, sha, location)
            return
        if len(self.seen) >= self.max_candidates:
            self.stats['candidate_limit_reached'] = 1
            return
        self.seen.add(sha)
        self.stats['unique_complete_tls_shaped_candidates'] += 1
        matched = False
        if self.crypto_available and 22 <= len(raw) <= 16645:
            trials = deque()
            for state in self.keys:
                try:
                    sequences = iter(record_sequences(raw, state))
                    trials.append((state, next(sequences), sequences))
                except StopIteration:
                    continue
                except EvidenceError:
                    continue
            while trials:
                state, trial_sequence, sequences = trials.popleft()
                if self.stats['authentication_attempts'] >= self.max_attempts:
                    self.stats['authentication_limit_reached'] = 1
                    break
                self.stats['authentication_attempts'] += 1
                try:
                    sequence, plaintext = decrypt_record(raw, state, self.aes[state.identifier], trial_sequence)
                    content_type, padding = raw[0], 0
                    if state.version == 0x304:
                        plaintext, content_type, padding = tls13_content(plaintext)
                except self.invalid_tag:
                    self.stats['authentication_rejections'] += 1
                    try:
                        trials.append((state, next(sequences), sequences))
                    except StopIteration:
                        pass
                    continue
                except Exception as exc:
                    self.issues.append(type(exc).__name__ + ': ' + str(exc))
                    continue
                matched = True
                if len(self.records) >= self.max_records:
                    self.stats['record_output_limit_reached'] = 1
                    break
                ident = (state.identifier, sequence, sha)
                stem = 'tls/record-' + str(len(self.records) + 1).zfill(5)
                (self.output / (stem + '.tls')).write_bytes(raw)
                (self.output / (stem + '.plain')).write_bytes(plaintext)
                row = {'key_id': state.identifier, 'key_socket': state.socket, 'direction': 'tx',
                       'sequence': sequence, 'content_type': content_type, 'authentication': 'passed',
                       'tls_version': hex(state.version), 'inner_padding_bytes': padding,
                       'ciphertext_bytes': len(raw), 'plaintext_bytes': len(plaintext),
                       'ciphertext_sha256': sha, 'plaintext_sha256': digest(plaintext),
                       'ciphertext_file': stem + '.tls', 'plaintext_file': stem + '.plain',
                       'sources': [], 'current_buffer_owner': 'see_sources_not_established_by_authentication'}
                self.bounded_location(row, location)
                self.records[ident] = row
                break
        if not matched:
            # Candidate exports are bounded independently from authentication.
            self.stats['unverified_candidates'] += 1
            if not self.save_candidate(raw, sha, location):
                self.stats['candidate_details_omitted'] += 1

    def save_candidate(self, raw, sha, location):
        corroborated = location.get('kind') != 'physical_carve' or bool(location.get('packet'))
        if len(self.candidates) >= (2000 if corroborated else 200):
            return False
        rel = 'tls/candidate-' + str(len(self.candidates) + 1).zfill(5) + '.bin'
        (self.output / rel).write_bytes(raw)
        item = {'classification': 'tls_header_shape_only', 'file': rel, 'bytes': len(raw),
                'sha256': sha, 'sources': [], 'reason': 'no_usable_tx_key' if not self.keys
                else 'no_authenticated_match_with_available_keys_and_method'}
        self.bounded_location(item, location)
        self.candidates[sha] = item
        return True

    def source(self, data, source):
        for offset, raw in record_candidates(data):
            self.consume(raw, {**source, 'offset': offset})

    def carve(self, max_bytes):
        for base, data, overlap, fresh in physical_chunks(self.case, max_bytes):
            self.stats['selected_bytes_scanned'] += fresh
            for offset, raw in record_candidates(data):
                # Ignore records wholly processed in the overlap last time.
                if offset + len(raw) <= overlap:
                    continue
                pa = base + offset
                packet = nearby_packet(self.case, base, data, offset, len(raw))
                self.consume(raw, {'kind': 'physical_carve', 'physical_address': hex(pa),
                                   'spans': self.case.spans(pa, len(raw)),
                                   'packet': packet,
                                   'ownership': 'current_kernel_buffer_owner_not_established'})
            if self.stats['candidate_limit_reached']:
                break
        self.stats['scan_byte_limit_reached'] = int(self.stats['selected_bytes_scanned'] <
                                                  self.case.manifest['payload_bytes'])

    def result(self):
        rows = sorted(self.records.values(), key=lambda r: (r['key_id'], r['sequence'], r['ciphertext_sha256']))
        self.stats['candidate_details_omitted'] = max(0, self.stats['unverified_candidates'] - len(self.candidates))
        return {'scope': 'TLS_1_2_and_1_3_software_kTLS_AES_GCM_TX_only',
                'crypto_available': self.crypto_available, 'crypto_engine': 'stdlib_aes_gcm', 'usable_tx_keys': len(self.keys),
                'authenticated_records': len(rows),
                'authenticated_plaintext_bytes': sum(r['plaintext_bytes'] for r in rows),
                'statistics': dict(self.stats), 'records': rows, 'candidates': list(self.candidates.values()),
                'issues': self.issues,
                'limits': ['RX sequence recovery, other ciphers and hardware offload are not implemented.',
                           'TLS 1.3 tries the current key epoch from the observed current counter back to its initial sequence; keys take turns within the global authentication budget.',
                           'No successful authentication means no verified plaintext, not proof that no key exists.',
                           'Carving does not establish present kernel buffer ownership or a complete conversation.',
                           'Only complete retained records are attempted; missing memory is never zero-filled.',
                           'No raw key is exported. Key source addresses and SHA256 remain available.']}
