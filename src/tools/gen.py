"""Print a password hash using the salt configured on the VPN server."""

from hashlib import sha256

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
	"""Return the hexadecimal password digest for a database record."""
	return sha256((password + salt).encode("ascii")).hexdigest()

password = argv[1];
salt = config.config["SALT"];

print(generate_hashed_password(password, salt));
