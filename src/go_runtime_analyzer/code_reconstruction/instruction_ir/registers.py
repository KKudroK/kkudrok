"""AMD64 register slices; 32-bit GPR writes zero the upper half."""
REGISTERS={}
for base,parts in {'rax':('eax','ax','al','ah'),'rbx':('ebx','bx','bl','bh'),
                  'rcx':('ecx','cx','cl','ch'),'rdx':('edx','dx','dl','dh'),
                  'rsi':('esi','si','sil'),'rdi':('edi','di','dil'),
                  'rbp':('ebp','bp','bpl'),'rsp':('esp','sp','spl')}.items():
    REGISTERS[base]=(base,64,0)
    for name,width,lsb in zip(parts,(32,16,8,8),(0,0,0,8)):REGISTERS[name]=(base,width,lsb)
for i in range(8,16):
    for suffix,width in (('',64),('d',32),('w',16),('b',8)):REGISTERS[f'r{i}{suffix}']=(f'r{i}',width,0)
for i in range(16):REGISTERS[f'xmm{i}']=(f'xmm{i}',128,0)
GPRS=tuple(n for n,(base,w,_) in REGISTERS.items() if n==base and w==64)
CANONICAL={n:w for n,(base,w,_) in REGISTERS.items() if n==base}
FLAGS=('cf','pf','af','zf','sf','of')
CANONICAL.update({f:1 for f in FLAGS})
