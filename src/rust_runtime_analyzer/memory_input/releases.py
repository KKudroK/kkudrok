"""Rust release identities
"""
from types import MappingProxyType


RELEASES = MappingProxyType({
    '6b00bc3880198600130e1cf62b8f8a93494488cc': '1.88.0',
    '1159e78c4747b02ef996e55082b704c09b970588': '1.90.0',
    'f8297e351a40c1439a467bbbb6879088047f50b3': '1.91.0',
    'ed61e7d7e242494fb7057f2657300d9e77bb4fcb': '1.91.1',
    'ded5c06cf21d2b93bffd5d884aa6e96934ee4234': '1.92.0',
    '01f6ddf7588f42ae2d7eb0a2f21d44e8e96674cf': '1.93.1',
    '4a4ef493e3a1488c6e321570238084b38948f6db': '1.94.0',
    'e408947bfd200af42db322daf0fadfe7e26d3bd1': '1.94.1',
    '59807616e1fa2540724bfbac14d7976d7e4a3860': '1.95.0',
    '2d8144b7880597b6e6d3dfd63a9a9efae3f533d3': '1.97.0',
    '8bab26f4f68e0e26f0bb7960be334d5b520ea452': '1.97.1',
    '88d9e12ae178fab0fb5cc050a94da85685d449ea': '1.98.0',
    'b940084d7eb6a299eb4bfeb8e34901bc051e7ac4': '1.99.0',
    '58cf8f9c35b355199727627d07ae34a4e2846d67': '1.99.1',
})


def release_for(commit_hash):
    return RELEASES.get(commit_hash)
