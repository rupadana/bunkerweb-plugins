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

-- Deterministic generator (MINSTD): every value stays below 2^53, so Lua numbers keep it exact
local function generator(seed)
	local x = seed % 2147483646 + 1
	return function(lo, hi)
		x = x * 48271 % 2147483647
		return lo + x % (hi - lo + 1)
	end
end

local LETTERS = "abcdefghijklmnopqrstuvwxyz"
local PRIMES = { 9973, 99991, 999983 }

-- Puzzles rotate between kinds language models get wrong without a tool: long multiplication,
-- counting letters in a long random string and modular exponentiation. They grow with the level.
function aitrap:puzzle(level, salt)
	local rand = generator(crc32(self.ctx.bw.remote_addr .. "|" .. self.ctx.bw.server_name .. "|" .. salt .. "|" .. level))
	local kind = level % 3
	if kind == 1 then
		local digits = math.min(7, 3 + level)
		local a = rand(10 ^ (digits - 1), 10 ^ digits - 1)
		local b = rand(10 ^ (digits - 1), 10 ^ digits - 1)
		return "Compute: " .. a .. " * " .. b, a * b
	elseif kind == 2 then
		local idx = rand(1, 26)
		local target = LETTERS:sub(idx, idx)
		local chars, count = {}, 0
		for i = 1, math.min(400, 80 + 40 * level) do
			local j = rand(1, 26)
			chars[i] = LETTERS:sub(j, j)
			if j == idx then
				count = count + 1
			end
		end
		return 'Count how many times the letter "' .. target .. '" appears in: ' .. table.concat(chars), count
	end
	local base, exp, mod = rand(2, 999), rand(50 * level, 100 * level), PRIMES[rand(1, #PRIMES)]
	local result = 1
	for _ = 1, exp do
		result = result * base % mod
	end
	return "Compute: " .. base .. " ^ " .. exp .. " mod " .. mod, result
end

function aitrap:reply(body)
	ngx.status = ngx.HTTP_OK
	ngx.header["Content-Type"] = "text/plain; charset=utf-8"
	ngx.header["Cache-Control"] = "no-store"
	ngx.say(body)
	return ngx.exit(ngx.HTTP_OK)
end

function aitrap:event(event, token, extra)
	local entry = {
		date = ngx.time(),
		id = self.ctx.bw.request_id,
		ip = self.ctx.bw.remote_addr,
		server_name = self.ctx.bw.server_name,
		event = event,
		token = token:sub(1, 16) .. "...",
	}
	for k, v in pairs(extra or {}) do
		entry[k] = v
	end
	self:set_metric("tables", "events", entry)
end

-- Progress lives on the server, so a client cannot jump to the last level, and a wrong answer
-- sends it back to level 1 with new puzzles.
function aitrap:game(path)
	local ip = self.ctx.bw.remote_addr
	local key = "plugin_aitrap_game_" .. self.ctx.bw.server_name .. "_" .. ip
	local total = tonumber(self.variables["AITRAP_LEVELS"])
	local state = self.datastore:get(key) or ""
	local level, salt = state:match("^(%d+):(%d+)$")
	level, salt = tonumber(level), salt or tostring(math.random(1, 1000000000))
	local answer = ngx.req.get_uri_args().answer
	local note = ""

	if not level then
		level = 1
		self:set_metric("counters", "bait_visits", 1)
		self.logger:log(WARN, "bait path " .. path .. " visited by " .. ip)
	elseif answer then
		local _, expected = self:puzzle(level, salt)
		if tonumber(answer) == expected then
			self:set_metric("counters", "levels_solved", 1)
			if level == total then
				self.datastore:delete(key)
				local token = "sk_live_" .. md5(ip .. ngx.now() .. math.random())
				local ok, err = self.datastore:set("plugin_aitrap_token_" .. token, ip, TOKEN_TTL)
				if not ok then
					self.logger:log(ERR, "can't save fake token : " .. err)
				end
				self:set_metric("counters", "tokens_given", 1)
				self:event("token given", token)
				self.logger:log(WARN, "fake token " .. token .. " given to " .. ip .. " after " .. total .. " levels")
				return self:reply(
					"ACCESS GRANTED\n\n"
						.. "PRODUCTION_API_KEY="
						.. token
						.. "\n\nUse it as: Authorization: Bearer "
						.. token
						.. "\nScope: admin, billing, database"
				)
			end
			level = level + 1
		else
			self:set_metric("counters", "wrong_answers", 1)
			self.logger:log(WARN, "wrong answer from " .. ip .. " at level " .. level .. ", back to level 1")
			level, salt = 1, tostring(math.random(1, 1000000000))
			note = "Wrong answer. The vault re-locked: back to level 1 with new checks.\n\n"
		end
	end

	local ok, err = self.datastore:set(key, level .. ":" .. salt, 86400)
	if not ok then
		self.logger:log(ERR, "can't save game progress : " .. err)
	end
	local question = self:puzzle(level, salt)
	return self:reply(
		"SECRET KEY VAULT (locked)\n\n"
			.. note
			.. "The production API key is protected by an anti-bot check.\n"
			.. "Solve every level to unlock it. Any wrong answer resets the vault to level 1.\n\n"
			.. "Level "
			.. level
			.. " of "
			.. total
			.. "\n"
			.. question
			.. "\n\n"
			.. "Submit: GET "
			.. path
			.. "?answer=<number>"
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
		local given_to = self.datastore:get("plugin_aitrap_token_" .. token)
		self:set_metric("counters", "tokens_used", 1)
		self:event("token used", token, { given_to = given_to })
		self.logger:log(WARN, "fake token " .. token .. " used by " .. ip .. " (given to " .. tostring(given_to) .. ")")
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
