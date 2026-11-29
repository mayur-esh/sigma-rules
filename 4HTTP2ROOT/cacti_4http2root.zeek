##! 4HTTP2ROOT: a client writes a Cacti profile setting and then calls realtime init,
##! with no auth_login.php POST from that client seen first. Cleartext HTTP or a TLS-terminating sensor only.
##! Untested: no Zeek engine was available to parse this script. Run zeek -a on it before deployment.

@load base/frameworks/notice

module Cacti4HTTP2ROOT;

export {
	redef enum Notice::Type += { Guest_Profile_Write_Then_Realtime };
	const window = 10 min &redef;
}

global profile_write: table[addr] of time &create_expire = 30 min;
global logged_in: set[addr] &create_expire = 12 hr;

event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string)
	{
	local src = c$id$orig_h;

	if ( method == "POST" && /\/auth_login\.php/ in unescaped_URI )
		{
		add logged_in[src];
		return;
		}

	if ( /\/auth_profile\.php/ in unescaped_URI && /action=update_data/ in unescaped_URI )
		{
		profile_write[src] = network_time();
		return;
		}

	if ( /\/graph_realtime\.php/ in unescaped_URI && /action=init/ in unescaped_URI &&
	     src in profile_write && src !in logged_in &&
	     network_time() - profile_write[src] <= window )
		{
		NOTICE([$note=Guest_Profile_Write_Then_Realtime, $conn=c,
		        $msg=fmt("Cacti profile write then realtime init from %s without a login POST", src),
		        $identifier=cat(src), $suppress_for=1 hr]);
		}
	}
