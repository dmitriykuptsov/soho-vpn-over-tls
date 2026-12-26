"""Configure the DNS resolver on the Linux VPN gateway."""

from ipaddress import IPv4Address
from pathlib import Path


class DNS:
	"""Restore the resolver contents when the VPN session ends."""

	def __init__(self, cleanup, path="/etc/resolv.conf"):
		"""Use the session's cleanup stack to restore the resolver file."""
		self.cleanup = cleanup
		self.path = Path(path)

	def configure_dns(self, dns_server):
		"""Update the resolver in place to preserve symlinks and file permissions."""
		settings = f"nameserver {IPv4Address(dns_server)}\n".encode("ascii")
		with self.path.open("r+b") as resolver:
			original = resolver.read()
			if original == settings:
				return
			resolver.seek(0)
			try:
				resolver.write(settings)
				resolver.truncate()
				resolver.flush()
			except OSError:
				resolver.seek(0)
				resolver.write(original)
				resolver.truncate()
				raise
			self.cleanup.callback(self._restore, original, settings)

	def _restore(self, original, settings):
		"""Leave later changes made by another resolver manager intact."""
		if self.path.read_bytes() == settings:
			self.path.write_bytes(original)
