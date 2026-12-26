"""Convert IPv4 addresses and check buffers used by the VPN protocol."""


class Utils():
	"""Provide IPv4 conversions and checks for protocol buffers."""

	@staticmethod
	def ip_to_int(ip):
		"""Convert a dotted-decimal IPv4 address to an integer.

		>>> Utils.ip_to_int("192.168.0.1")
		3232235521
		"""
		ip_i = 0;
		ip = ip.split(".");
		ip = [int(x) for x in ip];
		l = len(ip);
		i = 0;
		for p in ip:
			ip_i += (p << (8*(l - i - 1)))
			i += 1;
		return ip_i

	@staticmethod
	def int_to_ip(ip):
		"""Convert an integer to a dotted-decimal IPv4 address.

		>>> Utils.int_to_ip(3232235521)
		'192.168.0.1'
		"""
		return str((ip >> 24) & 0xFF) + "." + str((ip >> 16) & 0xFF) + "." + str((ip >> 8) & 0xFF) + "." + str(ip & 0xFF);

	@staticmethod
	def check_buffer_is_empty(buf):
		"""Return True unless buf is a nonempty bytes or bytearray object."""
		if buf == None:
			return True;

		if not isinstance(buf, bytearray) and not isinstance(buf, bytes):
			return True;

		if len(buf) == 0:
			return True;

		return False;
