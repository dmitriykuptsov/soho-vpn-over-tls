"""Check VPN credentials against stored password hashes."""

from hashlib import sha256
from binascii import hexlify


class Database():
	"""Define the authentication interface used by the VPN server."""

	def __init__(self):
		"""Initialize the default authentication backend."""
		pass

	def is_authentic(self, username, password, salt):
		"""Accept all credentials in the base implementation."""
		return True;


class FileDatabase(Database):
	"""Verify client credentials against a file of usernames and password hashes."""

	@staticmethod
	def load_database(file):
		"""Return a mapping of usernames to hex digests from space-separated records."""
		contents = None;
		with open(file) as f:
			contents = f.readlines();
		records = dict();
		for line in contents:
			record = line.split(" ");
			records[record[0]] = record[1].strip();
		return records;

	def __init__(self, file):
		"""Load the credential records from the specified file."""
		super().__init__();
		self.records = FileDatabase.load_database(file);

	def is_authentic(self, username, password, salt):
		"""Compare the salted password digest with the stored digest.

		Raise KeyError if the supplied username has no record.
		"""
		if not username or not password:
			return False;
		if not isinstance(password, bytearray) and not isinstance(password, bytes):
			return False;
		hash = sha256();
		salted_password = ''.join([chr(c) for c in bytearray(password)]) + salt;
		hash.update(salted_password.encode('ascii'));
		return self.records[''.join([chr(c) for c in bytearray(username)])] == hexlify(hash.digest()).decode("ascii");
