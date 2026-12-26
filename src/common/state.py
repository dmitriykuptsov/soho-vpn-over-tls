"""Track the connection states shared by the VPN client and server."""

VPN_TLS_STATE_UNKONWN                = 0x1;
VPN_TLS_STATE_CONNECTED              = 0x2;
VPN_TLS_STATE_WAITING_AUTHENTICATION = 0x3;
VPN_TLS_STATE_AUTHENTICATED          = 0x4;
VPN_TLS_STATE_CONFIGURED             = 0x5;
VPN_TLS_STATE_RUNNING                = 0x6;
VPN_TLS_STATE_STALLED                = 0x7;


class State():
	"""Store the numeric state of a VPN session."""

	def __init__(self):
		"""Start with an unknown connection state."""
		self.state = VPN_TLS_STATE_UNKONWN;

	def get_state(self):
		"""Return the current numeric state."""
		return self.state;

	def set_state(self, state = VPN_TLS_STATE_UNKONWN):
		"""Set the numeric state, defaulting to unknown."""
		self.state = state;


class StateMachine():
	"""Query and update the stages of a VPN connection."""

	def __init__(self):
		"""Start a session in the unknown state."""
		self.state = State();

	def is_unknown(self):
		"""Return whether the session is in the unknown state."""
		return self.state.get_state() == VPN_TLS_STATE_UNKONWN;

	def is_connected(self):
		"""Return whether the TLS connection is ready for authentication."""
		return self.state.get_state() == VPN_TLS_STATE_CONNECTED;

	def is_authenticated(self):
		"""Return whether authentication succeeded and configuration is pending."""
		return self.state.get_state() == VPN_TLS_STATE_AUTHENTICATED;

	def is_waiting_for_authentication(self):
		"""Return whether the client is awaiting an authentication reply."""
		return self.state.get_state() == VPN_TLS_STATE_WAITING_AUTHENTICATION;

	def is_configured(self):
		"""Return whether the tunnel is configured and ready to start forwarding."""
		return self.state.get_state() == VPN_TLS_STATE_CONFIGURED;

	def is_running(self):
		"""Return whether the session is in the forwarding state."""
		return self.state.get_state() == VPN_TLS_STATE_RUNNING;

	def is_stalled(self):
		"""Return whether the connection has stalled."""
		return self.state.get_state() == VPN_TLS_STATE_STALLED;

	def unknown(self):
		"""Reset the session to the unknown state."""
		self.state.set_state(VPN_TLS_STATE_UNKONWN);

	def connected(self):
		"""Mark the TLS connection as ready for authentication."""
		self.state.set_state(VPN_TLS_STATE_CONNECTED);

	def waiting_for_authentication(self):
		"""Mark the client as awaiting an authentication reply."""
		self.state.set_state(VPN_TLS_STATE_WAITING_AUTHENTICATION);

	def authenticated(self):
		"""Mark authentication as complete."""
		self.state.set_state(VPN_TLS_STATE_AUTHENTICATED);

	def configured(self):
		"""Mark tunnel configuration as complete."""
		self.state.set_state(VPN_TLS_STATE_CONFIGURED);

	def running(self):
		"""Mark the session as forwarding traffic."""
		self.state.set_state(VPN_TLS_STATE_RUNNING);

	def stalled(self):
		"""Mark the session as stalled."""
		self.state.set_state(VPN_TLS_STATE_STALLED);

	def __str__(self):
		"""Return the numeric state as a string."""
		return str(self.state.get_state())
