"""Join observations only by same-dump kernel object identity, never path or PID alone."""
from .common.file_identity import normalized_address, same_file_object
from .common.capture import require


def join_results(relations, network=None, catalog=(), image_sha256=None):
    capture = relations.get('capture', {})
    image_sha256 = image_sha256 or capture.get('sha256')
    require(bool(image_sha256), 'A verified dump hash is required for cross-engine links')
    require(capture.get('sha256') == image_sha256 and capture.get('sha256_verified') is True,
            'Relationship input hash is not verified')
    if network is not None:
        require(network.get('input', {}).get('lime_sha256') == image_sha256, 'Network results belong to a different dump')
    by_inode, by_socket, links = {}, {}, []
    for i, row in enumerate(catalog):
        identity = row.get('file_identity') or {}
        require(not identity.get('image_sha256') or identity['image_sha256'] == image_sha256,
                'File catalog belongs to a different dump')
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
