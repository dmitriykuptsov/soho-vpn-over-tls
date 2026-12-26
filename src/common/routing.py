"""Manage the IPv4 routes used by the VPN client.

The default route carries traffic through the tunnel. A host route keeps
the TLS connection to the VPN server on the original gateway. The NAT
and DNS helpers manage forwarding, masquerading and resolver settings.
"""

from os import system


class Routing():
	"""Manage the default route and the route to the VPN server."""

	def __init__(self):
		"""Create a helper for the host routing table."""
		pass

	def configure_default_route(self, default_gw):
		"""Replace the default route with one through the supplied gateway."""
		system("ip route del default");
		system("ip route add default via %s" % (default_gw));

	def configure_tunnel_route(self, server_ip, default_gw):
		"""Route the VPN server address through the original gateway."""
		system("ip route add %s via %s" % (server_ip, default_gw));

	def restore_default_route(self, default_gw):
		"""Replace the tunnel default route with the original gateway route."""
		system("ip route del default");
		system("ip route add default via %s" % (default_gw));
