"""Join observations only by same-dump kernel object identity, never path or PID alone."""
import os

from .common.file_identity import normalized_address, same_file_object
from .common.capture import require


def _hash_check_skipped(capture):
    flag = os.environ.get('KKUDROK_SKIP_HASH_VERIFY', '').strip().lower()
    if flag in ('1', 'true', 'yes'):
        return True
    return capture.get('sha256_verified') is False and capture.get('hashes_verified') is False


def join_results(relations, network=None, catalog=(), image_sha256=None):
    capture = relations.get('capture', {})
    skip_hash = _hash_check_skipped(capture)
    image_sha256 = image_sha256 or capture.get('sha256')
    if not skip_hash:
        require(bool(image_sha256), 'A verified dump hash is required for cross-engine links')
        require(capture.get('sha256') == image_sha256 and capture.get('sha256_verified') is True,
                'Relationship input hash is not verified')
        if network is not None:
            require(network.get('input', {}).get('lime_sha256') == image_sha256,
                    'Network results belong to a different dump')
    elif image_sha256:
        if capture.get('sha256'):
            require(capture.get('sha256') == image_sha256, 'Relationship input hash mismatch')
        net_hash = (network or {}).get('input', {}).get('lime_sha256')
        if net_hash:
            require(net_hash == image_sha256, 'Network results belong to a different dump')
    by_inode, by_socket, links = {}, {}, []
    for i, row in enumerate(catalog):
        identity = row.get('file_identity') or {}
        if image_sha256 and identity.get('image_sha256'):
            require(identity['image_sha256'] == image_sha256, 'File catalog belongs to a different dump')
        key = normalized_address(identity.get('inode_address'))
        if key:
            by_inode.setdefault(key, []).append((i, row))
    for i, socket in enumerate((network or {}).get('sockets', [])):
        key = normalized_address(socket.get('sock_address'))
        if key:
            by_socket.setdefault(key, []).append(i)
    for address, resource in relations.get('files', {}).items():
        resource_ref = '/files/' + address
        identity = {'image_sha256': image_sha256, 'inode_address': resource.get('inode_address'),
                    'inode_number': resource.get('inode'), 'superblock_address': resource.get('superblock_address'),
                    'mapping_address': resource.get('inode_mapping_address', resource.get('mapping_address'))}
        for i, row in by_inode.get(normalized_address(identity['inode_address']), []):
            other = row.get('file_identity') or {}
            if same_file_object(identity, other):
                links.append({'kind': 'same_inode_object', 'relations_ref': resource_ref,
                              'files_row': i, 'file_id': row.get('id'),
                              'content_status': row.get('status'),
                              'basis': 'same_dump_inode_and_available_identity_fields'})
        sk = normalized_address(resource.get('sk_address'))
        for i in by_socket.get(sk, []):
            if sk:
                links.append({'kind': 'same_socket_object', 'relations_ref': resource_ref,
                              'network_ref': '/sockets/' + str(i), 'sk_address': resource['sk_address']})
    return {'schema_version': 1, 'image_sha256': image_sha256, 'links': links,
            'meaning': 'Same captured kernel object; not proof of simultaneous user activity or content ownership.'}
