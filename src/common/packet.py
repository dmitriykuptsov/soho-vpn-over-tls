"""Encode and decode VPN control and data packets.

Each packet starts with a two-byte type and a two-byte body length. The body
contains attributes with a one-byte type, a three-byte length and a value.
Lengths are in bytes and exclude the corresponding header. All header fields
use network byte order, as does the four-byte tunnel MTU.

>>> auth = AuthenticationPacket()
>>> auth.set_username(b"guest")
>>> auth.set_password(b"example")
>>> bytes(AuthenticationPacket(auth.get_buffer()).get_username())
b'guest'
>>> config = ConfigurationPacket()
>>> config.set_ipv4_address(b"10.0.0.2")
>>> bytes(config.get_ipv4_address())
b'10.0.0.2'
>>> data = DataPacket()
>>> data.set_payload(b"payload")
>>> bytes(DataPacket(data.get_buffer()).get_payload())
b'payload'
"""

import struct


# Packet header field sizes and offsets
PACKET_LENGTH_FIELD_LENGTH = 0x2;
PACKET_TYPE_FIELD_LENGTH   = 0x2;

PACKET_TYPE_FIELD_OFFSET   = 0x0;
PACKET_LENGTH_FIELD_OFFSET = 0x2;

# Offset for the attributes
PACKET_ATTR_OFFSET         = 0x4;

# Attribute field lengths and offsets
ATTR_TYPE_FIELD_LENGTH     = 0x1;
ATTR_LENGTH_FIELD_LENGTH   = 0x3;
ATTR_LENGTH_FIELD_OFFSET   = 0x1;
ATTR_VALUE_FIELD_OFFSET    = 0x4;

# Attribute types
ATTR_TYPE_PASSWORD         = 0x1;
ATTR_TYPE_USERNAME         = 0x2;
ATTR_TYPE_IPV4_ADDRESS     = 0x3;
ATTR_TYPE_DEFAULT_GATEWAY  = 0x4;
ATTR_TYPE_NETMASK          = 0x5;
ATTR_TYPE_MTU              = 0x6;
ATTR_TYPE_USERDATA         = 0x7;

# Packet types
PACKET_TYPE_AUTHENTICATION = 0x1;
PACKET_TYPE_CONFIGURATION  = 0x2;
PACKET_TYPE_DATA           = 0x3;
PACKET_TYPE_ACK            = 0x4;
PACKET_TYPE_NACK           = 0x5;
PACKET_TYPE_PING           = 0x6;
PACKET_TYPE_PONG           = 0x7;

MTU = struct.Struct("!I")


class PacketReader:
	"""Read whole VPN packets from TLS while retaining bytes for the next packet."""

	def __init__(self, sock, buffer_size):
		"""Keep a separate receive buffer for each TLS stream."""
		self.sock = sock
		self.buffer_size = buffer_size
		self.buffer = bytearray()

	def _fill(self, size):
		"""Buffer at least size bytes, keeping any additional data for later."""
		while len(self.buffer) < size:
			chunk = self.sock.recv(self.buffer_size)
			if not chunk:
				raise EOFError("TLS connection closed while reading a packet")
			self.buffer.extend(chunk)

	def read_exactly(self, size):
		"""Consume a fixed-size message without interpreting its length field."""
		self._fill(size)
		frame = self.buffer[:size]
		del self.buffer[:size]
		return frame

	def read(self):
		"""Return one full packet, including the original header."""
		self._fill(Packet.get_header_length())
		return self.read_exactly(Packet.get_total_length(self.buffer))


class Packet():
	"""Represent a VPN packet with a fixed header and variable-length attributes."""

	packet_type = None

	def __init__(self, buf=None):
		"""Set the type for outgoing packets and preserve the header on receipt."""
		if buf is None:
			self.buf = [0] * self.get_header_length()
			if self.packet_type is not None:
				self.set_type(self.packet_type)
		else:
			if len(buf) < self.get_header_length() or len(buf) != self.get_total_length(buf):
				raise ValueError("Invalid packet length")
			self.buf = buf

	def get_buffer(self):
		"""Return a bytearray copy of the complete packet."""
		return bytearray(self.buf);

	def set_type(self, type):
		"""Write the two-byte packet type in network byte order."""
		self.buf[PACKET_TYPE_FIELD_OFFSET] = (type >> 8) & 0xFF;
		self.buf[PACKET_TYPE_FIELD_OFFSET + 1] = (type & 0xFF);

	def get_type(self):
		"""Return the numeric type from the packet header."""
		return (
			((self.buf[PACKET_TYPE_FIELD_OFFSET] << 8)) +
			(self.buf[PACKET_TYPE_FIELD_OFFSET + 1] & 0xFF)
		);

	def set_length(self, length):
		"""Write the packet body length in bytes, excluding the header."""
		self.buf[PACKET_LENGTH_FIELD_OFFSET] = (length >> 8) & 0xFF;
		self.buf[PACKET_LENGTH_FIELD_OFFSET + 1] = (length & 0xFF);

	def get_length(self):
		"""Return the declared packet body length in bytes."""
		return (
			((self.buf[PACKET_LENGTH_FIELD_OFFSET] << 8)) +
			(self.buf[PACKET_LENGTH_FIELD_OFFSET + 1] & 0xFF)
		);

	@staticmethod
	def get_total_length(buf):
		"""Read the header in buf and return the total packet size in bytes."""
		return (((buf[PACKET_LENGTH_FIELD_OFFSET] << 8)) +
			(buf[PACKET_LENGTH_FIELD_OFFSET + 1] & 0xFF) + 
			PACKET_LENGTH_FIELD_LENGTH +
			PACKET_TYPE_FIELD_LENGTH
			);

	@staticmethod
	def get_header_length():
		"""Return the combined size of the type and length fields in bytes."""
		return PACKET_LENGTH_FIELD_LENGTH + PACKET_TYPE_FIELD_LENGTH;

	def add_attribute(self, attr):
		"""Append an encoded attribute and update the packet body length."""
		length = self.get_length();
		offset = PACKET_ATTR_OFFSET + length;
		self.buf[offset:offset + len(attr.get_buffer())] = attr.get_buffer();
		self.set_length(length + len(attr.get_buffer()));

	def get_attributes(self):
		"""Decode the attributes in the order they appear in the packet."""
		attributes = [];
		length = self.get_length();
		attrs_buffer = self.buf[PACKET_ATTR_OFFSET:PACKET_ATTR_OFFSET + length];
		offset = 0;
		while offset < length:
			if length - offset < ATTR_VALUE_FIELD_OFFSET:
				raise ValueError("Incomplete attribute header")
			attr_length = (
				((attrs_buffer[offset + ATTR_LENGTH_FIELD_OFFSET] << 16)) +
				((attrs_buffer[offset + ATTR_LENGTH_FIELD_OFFSET + 1] << 8)) +
				((attrs_buffer[offset + ATTR_LENGTH_FIELD_OFFSET + 2]) & 0xFF)
				);
			end = offset + ATTR_VALUE_FIELD_OFFSET + attr_length
			if end > length:
				raise ValueError("Attribute exceeds packet length")
			attributes.append(Attribute(attrs_buffer[offset:end]))
			offset = end
		return attributes;


class Attribute():
	"""Represent a type, length and value within a VPN packet."""

	def __init__(self, buf = None):
		"""Use the supplied buffer or allocate an empty attribute header."""
		if not buf:
			self.buf = [0] * (ATTR_TYPE_FIELD_LENGTH + ATTR_LENGTH_FIELD_LENGTH);
		else:
			self.buf = buf;

	def set_type(self, type):
		"""Write the one-byte attribute type."""
		self.buf[0] = type;

	def get_type(self):
		"""Return the numeric attribute type."""
		return self.buf[0];

	def set_length(self, length):
		"""Write the value length as a three-byte integer in network byte order.

		The enclosing packet still limits the combined size of all encoded
		attributes to the range of its two-byte body length.
		"""
		self.buf[ATTR_LENGTH_FIELD_OFFSET] = (length >> 16) & 0xFF;
		self.buf[ATTR_LENGTH_FIELD_OFFSET + 1] = (length >> 8) & 0xFF;
		self.buf[ATTR_LENGTH_FIELD_OFFSET + 2] = (length & 0xFF);

	def get_length(self):
		"""Return the declared value length in bytes."""
		return (
			(self.buf[ATTR_LENGTH_FIELD_OFFSET + 0] << 16) + 
			(self.buf[ATTR_LENGTH_FIELD_OFFSET + 1] << 8) + 
			(self.buf[ATTR_LENGTH_FIELD_OFFSET + 2])
			);

	def set_value(self, value):
		"""Write the attribute value and update its length."""
		self.set_length(len(value));
		self.buf[ATTR_VALUE_FIELD_OFFSET:ATTR_VALUE_FIELD_OFFSET + len(value)] = value;

	def get_value(self):
		"""Return the value bytes following the attribute header."""
		length = self.get_length();
		return self.buf[ATTR_VALUE_FIELD_OFFSET:ATTR_VALUE_FIELD_OFFSET + length];

	def get_buffer(self):
		"""Return the underlying buffer containing the attribute header and value."""
		return self.buf;


class AcknowledgementPacket(Packet):
	"""Signal that the server accepted the client credentials."""

	packet_type = PACKET_TYPE_ACK


class NegativeAcknowledgementPacket(Packet):
	"""Signal that the server rejected the client credentials."""

	packet_type = PACKET_TYPE_NACK


class AuthenticationPacket(Packet):
	"""Carry the username and password for a client login."""

	packet_type = PACKET_TYPE_AUTHENTICATION

	def set_password(self, buf):
		"""Append the password as a packet attribute."""
		pass_attribute = Attribute();
		pass_attribute.set_value(buf);
		pass_attribute.set_type(ATTR_TYPE_PASSWORD);
		self.add_attribute(pass_attribute);

	def set_username(self, buf):
		"""Append the username as a packet attribute."""
		username_attribute = Attribute();
		username_attribute.set_value(buf);
		username_attribute.set_type(ATTR_TYPE_USERNAME);
		self.add_attribute(username_attribute);

	def get_username(self):
		"""Return the first username, or None if absent."""
		attributes = self.get_attributes();
		for attribute in attributes:
			if attribute.get_type() == ATTR_TYPE_USERNAME:
				return attribute.get_value();
		return None;

	def get_password(self):
		"""Return the first password, or None if absent."""
		attributes = self.get_attributes();
		for attribute in attributes:
			if attribute.get_type() == ATTR_TYPE_PASSWORD:
				return attribute.get_value();
		return None;


class ConfigurationPacket(Packet):
	"""Carry the network settings assigned to a VPN client."""

	packet_type = PACKET_TYPE_CONFIGURATION

	def set_netmask(self, buf):
		"""Append the subnet mask as a packet attribute."""
		netmask_attribute = Attribute();
		netmask_attribute.set_value(buf);
		netmask_attribute.set_type(ATTR_TYPE_NETMASK);
		self.add_attribute(netmask_attribute);

	def get_netmask(self):
		"""Return the first subnet mask, or None if absent."""
		attributes = self.get_attributes();
		for attribute in attributes:
			if attribute.get_type() == ATTR_TYPE_NETMASK:
				return attribute.get_value();
		return None;

	def set_default_gw(self, buf):
		"""Append the default gateway as a packet attribute."""
		default_gw_attribute = Attribute();
		default_gw_attribute.set_value(buf);
		default_gw_attribute.set_type(ATTR_TYPE_DEFAULT_GATEWAY);
		self.add_attribute(default_gw_attribute);

	def get_default_gw(self):
		"""Return the first default gateway, or None if absent."""
		attributes = self.get_attributes();
		for attribute in attributes:
			if attribute.get_type() == ATTR_TYPE_DEFAULT_GATEWAY:
				return attribute.get_value();
		return None;

	def set_mtu(self, buf):
		"""Append the encoded MTU as a packet attribute."""
		mtu_attribute = Attribute();
		mtu_attribute.set_value(buf);
		mtu_attribute.set_type(ATTR_TYPE_MTU);
		self.add_attribute(mtu_attribute);

	def get_mtu(self):
		"""Return the first encoded MTU, or None if absent."""
		attributes = self.get_attributes();
		for attribute in attributes:
			if attribute.get_type() == ATTR_TYPE_MTU:
				return attribute.get_value();
		return None;

	def set_ipv4_address(self, buf):
		"""Append the assigned IPv4 address as a packet attribute."""
		ipv4_attribute = Attribute();
		ipv4_attribute.set_value(buf);
		ipv4_attribute.set_type(ATTR_TYPE_IPV4_ADDRESS);
		self.add_attribute(ipv4_attribute);

	def get_ipv4_address(self):
		"""Return the first assigned IPv4 address, or None if absent."""
		attributes = self.get_attributes();
		for attribute in attributes:
			if attribute.get_type() == ATTR_TYPE_IPV4_ADDRESS:
				return attribute.get_value();
		return None;


class DataPacket(Packet):
	"""Carry a single TUN frame as a user data attribute."""

	packet_type = PACKET_TYPE_DATA

	def set_payload(self, payload):
		"""Append the TUN frame as a packet attribute."""
		payload_attr = Attribute();
		payload_attr.set_value(payload);
		payload_attr.set_type(ATTR_TYPE_USERDATA);
		self.add_attribute(payload_attr);

	def get_payload(self):
		"""Return the first TUN frame, or None if absent."""
		attributes = self.get_attributes();
		for attribute in attributes:
			if attribute.get_type() == ATTR_TYPE_USERDATA:
				return attribute.get_value();


class PingPacket(Packet):
	"""Represent a VPN ping request."""

	packet_type = PACKET_TYPE_PING


class PongPacket(Packet):
	"""Represent a VPN ping response."""

	packet_type = PACKET_TYPE_PONG
