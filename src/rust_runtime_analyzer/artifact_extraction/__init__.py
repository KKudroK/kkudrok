"""Processes, sockets, files, URLs, HTTP messages, endpoints and credentials with their owners."""
from .extract import Artifact, OwnershipIndex, extract_artifacts

__all__ = ['Artifact', 'OwnershipIndex', 'extract_artifacts']
