"""Print a password hash using the salt configured on the VPN server."""

from hashlib import sha256

from binascii import hexlify

from sys import argv

import sys
import os
sys.path.append(os.getcwd())

from server import config


def print_help():
	"""Print the command-line usage for the password hash generator."""
	print("<<<Password generation tool>>>");
	print("Usage:");
	print("python3 tools/gen.py <password>");

if len(argv) != 2:
	print_help()
	exit();


def generate_hashed_password(password, salt):
	"""Return the salted password digest as hexadecimal ASCII bytes."""
	hash = sha256();
	salted_password = password + salt;
	hash.update(salted_password.encode('ascii'));
	return hexlify(hash.digest());

password = argv[1];
salt = config.config["SALT"];

print(generate_hashed_password(password, salt));
