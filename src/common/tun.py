"""Read and write Linux TUN frames with their packet information headers.

The MTU covers the IP packet. The device prepends four bytes of flags and
protocol information, which the VPN carries with the packet in both directions.
"""

from pytun import TunTapDevice
from time import sleep

PSEUDO_HEADER_SIZE = 0x4;


class Tun():
	"""Read and write frames on a Linux TUN interface."""

	def __init__(self, name, address, netmask, mtu):
		"""Bring up the named interface with the given IPv4 address, netmask and MTU."""
		self.name = name;
		self.tun = TunTapDevice(self.name);
		self.tun.addr = address
		self.tun.netmask = netmask
		self.tun.mtu = mtu
		self.tun.up();

	def read(self, nbytes):
		"""Read up to nbytes of packet data plus the four-byte TUN header."""
		return self.tun.read(nbytes + PSEUDO_HEADER_SIZE);

	def write(self, buf):
		"""Write a frame including its TUN header and return the device write result."""
		return self.tun.write(buf);

	def close(self):
		"""Close the TUN device."""
		self.tun.close()
