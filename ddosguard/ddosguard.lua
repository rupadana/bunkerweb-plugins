local class = require "middleclass"
local plugin = require "bunkerweb.plugin"
local utils = require "bunkerweb.utils"

local ddosguard = class("ddosguard", plugin)

local ngx = ngx
local ERR = ngx.ERR
local WARN = ngx.WARN
local HTTP_TOO_MANY_REQUESTS = ngx.HTTP_TOO_MANY_REQUESTS
local add_ban = utils.add_ban
local get_country = utils.get_country
local get_deny_status = utils.get_deny_status
local get_security_mode = utils.get_security_mode
local is_whitelisted = utils.is_whitelisted

function ddosguard:initialize(ctx)
	plugin.initialize(self, "ddosguard", ctx)
end

function ddosguard:event(event, ip, requests, window)
	self:set_metric("tables", "events", {
		date = ngx.time(),
		id = self.ctx.bw.request_id,
		event = event,
		ip = ip,
		requests = requests .. " in " .. window .. "s",
		server_name = self.ctx.bw.server_name,
		security_mode = get_security_mode(self.ctx),
	})
end

function ddosguard:access()
	if self.variables["USE_DDOSGUARD"] ~= "yes" then
		return self:ret(true, "ddosguard not activated")
	end
	if is_whitelisted(self.ctx) then
		return self:ret(true, "client is whitelisted")
	end

	local ip, server = self.ctx.bw.remote_addr, self.ctx.bw.server_name
	local window = tonumber(self.variables["DDOSGUARD_WINDOW"])
	local dict = self.datastore.dict
	local prefix = "plugin_ddosguard_" .. server

	-- ponytail: fixed window counted per instance, use Redis counters if one client is spread over several instances
	local count, err = dict:incr(prefix .. "_ip_" .. ip, 1, 0, window)
	if not count then
		return self:ret(false, "can't count requests of IP " .. ip .. " : " .. err)
	end

	self:set_metric("counters", "requests", 1)
	local ip_threshold = tonumber(self.variables["DDOSGUARD_IP_THRESHOLD"])
	if count > ip_threshold then
		self:set_metric("counters", "flood_denied", 1)
		-- Once per window: in block mode the core ban stops the IP before this plugin runs again
		if count == ip_threshold + 1 then
			self:set_metric("counters", "ips_banned", 1)
			self:event("ip flooding", ip, count, window)
		end
		if get_security_mode(self.ctx) == "block" then
			local country = "local"
			if self.ctx.bw.ip_is_global then
				country = get_country(ip) or "unknown"
			end
			local ban_time = tonumber(self.variables["DDOSGUARD_BAN_TIME"])
			local ok, ban_err = add_ban(ip, "ddosguard", ban_time, server, country, "service")
			if not ok then
				self.logger:log(ERR, "can't ban IP " .. ip .. " : " .. ban_err)
			end
		end
		return self:ret(
			true,
			"IP " .. ip .. " is flooding (" .. count .. "/" .. ip_threshold .. " in " .. window .. "s)",
			get_deny_status()
		)
	end

	local service_threshold = tonumber(self.variables["DDOSGUARD_SERVICE_THRESHOLD"])
	if service_threshold == 0 then
		return self:ret(true, "attack mode disabled")
	end
	local total, total_err = dict:incr(prefix .. "_total", 1, 0, window)
	if not total then
		return self:ret(false, "can't count requests of service " .. server .. " : " .. total_err)
	end
	local attack = dict:get(prefix .. "_attack")
	if total > service_threshold then
		if not attack then
			self:set_metric("counters", "attacks", 1)
			self:event("attack mode started", "", total, window)
			self.logger:log(WARN, "attack mode started for " .. server .. " (" .. total .. " requests in " .. window .. "s)")
		end
		attack = true
		local ok, set_err = dict:set(prefix .. "_attack", true, tonumber(self.variables["DDOSGUARD_ATTACK_DURATION"]))
		if not ok then
			self.logger:log(ERR, "can't save attack mode : " .. set_err)
		end
	end

	local attack_threshold = tonumber(self.variables["DDOSGUARD_ATTACK_IP_THRESHOLD"])
	if attack and count > attack_threshold then
		self:set_metric("counters", "attack_limited", 1)
		return self:ret(
			true,
			"attack mode limit reached by IP " .. ip .. " (" .. count .. "/" .. attack_threshold .. " in " .. window .. "s)",
			HTTP_TOO_MANY_REQUESTS
		)
	end
	return self:ret(true, "request allowed")
end

return ddosguard
