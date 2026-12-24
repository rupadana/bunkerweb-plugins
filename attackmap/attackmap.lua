local cjson = require "cjson"
local class = require "middleclass"
local datastore = require "bunkerweb.datastore"
local plugin = require "bunkerweb.plugin"
local utils = require "bunkerweb.utils"

local attackmap = class("attackmap", plugin)

local ngx = ngx
local ERR = ngx.ERR
local sha1 = ngx.sha1_bin

local ROOT = "/etc/bunkerweb/plugins/attackmap/"
local ASSETS = { ["topojson.js"] = "application/javascript", ["world.json"] = "application/json" }
local FIELDS = { "id", "date", "ip", "country", "server_name", "method", "url", "status", "reason" }
local MAX_REPORTS = 500

function attackmap:initialize(ctx)
	plugin.initialize(self, "attackmap", ctx)
end

-- Checked here and not with the core auth basic plugin, which whitelisted clients skip.
-- No user or no password means nobody gets in.
function attackmap:authorized()
	local user, password = self.variables["ATTACKMAP_USER"] or "", self.variables["ATTACKMAP_PASSWORD"] or ""
	if user == "" or password == "" then
		return false
	end
	local encoded = (ngx.var.http_authorization or ""):match("^[Bb]asic%s+(%S+)$")
	local given = encoded and ngx.decode_base64(encoded)
	-- Comparing digests keeps the response time unrelated to how much of the password is right
	return given ~= nil and sha1(given) == sha1(user .. ":" .. password)
end

-- Same shape as the web UI action, so both pages share one script
function attackmap:attacks()
	local reports = {}
	local store = datastore:new(ngx.shared.metrics_datastore)
	for _, key in ipairs(store:keys()) do
		if key:match("^requests_%d+$") then
			local ok, list = pcall(cjson.decode, (store:get(key)))
			for _, report in ipairs(ok and type(list) == "table" and list or {}) do
				if report.security_mode ~= "detect" then
					reports[#reports + 1] = report
				end
			end
		end
	end
	table.sort(reports, function(a, b)
		return (tonumber(a.date) or 0) > (tonumber(b.date) or 0)
	end)
	local attacks = setmetatable({}, cjson.array_mt)
	for i = 1, math.min(#reports, MAX_REPORTS) do
		local attack = {}
		for _, field in ipairs(FIELDS) do
			attack[field] = tostring(reports[i][field] or ""):sub(1, 200)
		end
		attacks[i] = attack
	end
	return attacks
end

local function read(name)
	local file = assert(io.open(ROOT .. name, "rb"))
	local content = file:read("*a")
	file:close()
	return content
end

-- ponytail: fills the few Jinja expressions of the web UI template, the test fails if a new one is added there only
function attackmap:page()
	local lat, lon = (self.variables["ATTACKMAP_TARGET"] or ""):match("^([^,]+),([^,]+)$")
	local initial = cjson.encode({
		attacks = self:attacks(),
		target = { tonumber(lon) or 0, tonumber(lat) or 0 },
		live = "/attackmap-assets/data",
	})
	local nonce = utils.rand(32)
	local values = {
		script_nonce = nonce,
		["url_for('static', filename='libs/topojson-client/topojson-client.min.js')"] = "/attackmap-assets/topojson.js",
		-- "<" is escaped so an attack URL cannot close the script tag
		['pre_render.get("data", {}) | tojson'] = initial:gsub("<", "\\u003c"),
		['url_for("static", filename="json/countries.topojson") | tojson'] = '"/attackmap-assets/world.json"',
		["csrf_token() | tojson"] = '""',
	}
	local body = read("ui/template.html"):gsub("{{ (.-) }}", values)
	ngx.header["Content-Security-Policy"] = "default-src 'none'; script-src 'nonce-"
		.. nonce
		.. "'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'"
	return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Attack Map</title>'
		.. "<style>* { box-sizing: border-box; } body { margin: 0; background: #08111f; font-family: system-ui, sans-serif; line-height: 1.5; }</style></head>"
		.. '<body class="am-public">'
		.. body
		.. "</body></html>"
end

function attackmap:serve(part)
	ngx.header["X-Robots-Tag"] = "noindex"
	ngx.header["Cache-Control"] = "no-store"
	if not self:authorized() then
		-- Written here rather than with ngx.exit(401), so a custom 401 page does not hide the login prompt
		ngx.status = ngx.HTTP_UNAUTHORIZED
		ngx.header["WWW-Authenticate"] = 'Basic realm="Attack Map", charset="UTF-8"'
		ngx.header["Content-Type"] = "text/plain"
		return ngx.say("Sign in to see the attack map.")
	end
	local content_type, build = "text/html; charset=utf-8", self.page
	if part == "data" then
		content_type = "application/json"
		build = function()
			return cjson.encode({ data = { attacks = self:attacks() } })
		end
	elseif ASSETS[part] then
		content_type = ASSETS[part]
		ngx.header["Cache-Control"] = "private, max-age=86400"
		build = function()
			return read("files/" .. part)
		end
	end
	local ok, content = pcall(build, self)
	if not ok then
		self.logger:log(ERR, "can't build " .. part .. " : " .. content)
		return ngx.exit(ngx.HTTP_INTERNAL_SERVER_ERROR)
	end
	ngx.header["Content-Type"] = content_type
	ngx.print(content)
end

return attackmap
