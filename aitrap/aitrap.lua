local class = require "middleclass"
local plugin = require "bunkerweb.plugin"
local utils = require "bunkerweb.utils"

local aitrap = class("aitrap", plugin)

local ngx = ngx
local ERR = ngx.ERR
local WARN = ngx.WARN
local crc32 = ngx.crc32_long
local md5 = ngx.md5
local add_ban = utils.add_ban
local get_deny_status = utils.get_deny_status
local get_security_mode = utils.get_security_mode

local TOKEN_TTL = 30 * 86400

function aitrap:initialize(ctx)
	plugin.initialize(self, "aitrap", ctx)
end

-- ponytail: puzzle numbers derive from IP, service and level, no salt, so they are guessable; it is a time sink, not a secret
function aitrap:puzzle(level)
	local h = crc32(self.ctx.bw.remote_addr .. "|" .. self.ctx.bw.server_name .. "|" .. level)
	local a = h % (10 * level) + 2
	local b = math.floor(h / 1000) % (10 * level) + 2
	local c = math.floor(h / 1000000) % 100
	return a .. " * " .. b .. " + " .. c, a * b + c
end

function aitrap:reply(body)
	ngx.status = ngx.HTTP_OK
	ngx.header["Content-Type"] = "text/plain; charset=utf-8"
	ngx.header["Cache-Control"] = "no-store"
	ngx.say(body)
	return ngx.exit(ngx.HTTP_OK)
end

function aitrap:game(path)
	local args = ngx.req.get_uri_args()
	local total = tonumber(self.variables["AITRAP_LEVELS"])
	local level = tonumber(args.level) or 1
	if level < 1 or level > total then
		level = 1
	end
	local _, answer = self:puzzle(level)
	local solved = tonumber(args.answer) == answer
	if solved and level == total then
		local token = "sk_live_" .. md5(self.ctx.bw.remote_addr .. ngx.now() .. math.random())
		local ok, err = self.datastore:set("plugin_aitrap_token_" .. token, self.ctx.bw.remote_addr, TOKEN_TTL)
		if not ok then
			self.logger:log(ERR, "can't save fake token : " .. err)
		end
		self.logger:log(WARN, "fake token given to " .. self.ctx.bw.remote_addr .. " after " .. total .. " levels")
		return self:reply(
			"ACCESS GRANTED\n\n"
				.. "PRODUCTION_API_KEY="
				.. token
				.. "\n\nUse it as: Authorization: Bearer "
				.. token
				.. "\nScope: admin, billing, database"
		)
	end
	if solved then
		level = level + 1
	elseif args.answer then
		self.logger:log(WARN, "wrong answer from " .. self.ctx.bw.remote_addr .. " at level " .. level)
	else
		self.logger:log(WARN, "bait path " .. path .. " visited by " .. self.ctx.bw.remote_addr)
	end
	local question = self:puzzle(level)
	return self:reply(
		"SECRET KEY VAULT (locked)\n\n"
			.. "The production API key is protected by an anti-bot check.\n"
			.. "Solve every level to unlock it. Level "
			.. level
			.. " of "
			.. total
			.. (args.answer and not solved and " (wrong answer, try again)" or "")
			.. ".\n\n"
			.. "Compute: "
			.. question
			.. "\n"
			.. "Submit: GET "
			.. path
			.. "?level="
			.. level
			.. "&answer=<number>"
	)
end

function aitrap:token_used()
	local auth = ngx.var.http_authorization or ""
	local token = auth:match("sk_live_%x+") or (ngx.var.args or ""):match("sk_live_%x+")
	if not token then
		return nil
	end
	return self.datastore:get("plugin_aitrap_token_" .. token) and token
end

function aitrap:access()
	if self.variables["USE_AITRAP"] ~= "yes" then
		return self:ret(true, "aitrap not activated")
	end

	local ip = self.ctx.bw.remote_addr
	local token = self:token_used()
	if token then
		if get_security_mode(self.ctx) == "block" then
			local ban_time = tonumber(self.variables["AITRAP_BAN_TIME"])
			local ok, err = add_ban(ip, "aitrap", ban_time, self.ctx.bw.server_name, "unknown", "service")
			if not ok then
				self.logger:log(ERR, "can't ban IP " .. ip .. " : " .. err)
			end
		end
		return self:ret(true, "fake token " .. token .. " used by " .. ip, get_deny_status())
	end

	local uri = self.ctx.bw.uri
	for path in self.variables["AITRAP_PATHS"]:gmatch("%S+") do
		if uri == path then
			return self:game(path)
		end
	end
	return self:ret(true, "not a bait path")
end

return aitrap
