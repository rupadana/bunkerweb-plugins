local cjson = require "cjson"
local class = require "middleclass"
local datastore = require "bunkerweb.datastore"
local plugin = require "bunkerweb.plugin"
local rediskeys = require "bunkerweb.rediskeys"
local utils = require "bunkerweb.utils"

local attackmap = class("attackmap", plugin)

local ngx = ngx
local ERR = ngx.ERR
local sha1 = ngx.sha1_bin

local ROOT = "/etc/bunkerweb/plugins/attackmap/"
local ASSETS = { ["topojson.js"] = "application/javascript", ["world.json"] = "application/json" }
local FIELDS = { "id", "date", "ip", "country", "server_name", "method", "url", "status", "reason" }
local COUNTED = { "country", "ip", "server_name", "reason" }
-- Selectable period: minutes per bar of the chart. ui/actions.py has the same table.
local RANGES = { [15] = 1, [60] = 1, [360] = 10, [1440] = 30, [10080] = 180, [43200] = 1440 }
local DEFAULT_RANGE = 1440
local MAX_LATEST = 100
local MAX_RANK = 250
-- ponytail: same limit as ui/actions.py (what Redis keeps by default), a bigger history needs counting in Redis
local MAX_REPORTS = 10000
local REDIS_PAGE = 500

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

local function date(report)
	return tonumber(report.date) or 0
end

local function text(report, field)
	return tostring(report[field] or ""):sub(1, 200)
end

-- The most frequent values of a field, with their count
local function top(reports, field)
	local counts, values, result = {}, {}, {}
	for _, report in ipairs(reports) do
		local value = text(report, field)
		if not counts[value] then
			counts[value] = 0
			values[#values + 1] = value
		end
		counts[value] = counts[value] + 1
	end
	table.sort(values, function(a, b)
		return counts[a] > counts[b]
	end)
	for i = 1, math.min(#values, MAX_RANK) do
		result[values[i]] = counts[values[i]]
	end
	return result
end

-- Calls add() on the blocks kept in Redis, newest first, page after page until one is entirely older than start.
-- Memory is lost when BunkerWeb restarts and only covers this instance, Redis has the history of all of them.
function attackmap:read_redis(start, add)
	local ok, err = self.clusterstore:connect(true)
	if not ok then
		return self.logger:log(ERR, "can't connect to redis, counting from memory only : " .. err)
	end
	local key = rediskeys.reports(self.clusterstore.cluster_mode, {})[1]
	for offset = 0, MAX_REPORTS - 1, REDIS_PAGE do
		-- Counted from the end: blocks added meanwhile only make pages overlap, and add() skips duplicates
		local page
		page, err = self.clusterstore:call("lrange", key, -offset - REDIS_PAGE, -offset - 1)
		if not page then
			self.logger:log(ERR, "can't read blocks from redis : " .. tostring(err))
			break
		end
		local recent = false
		for _, raw in ipairs(page) do
			local decoded, report = pcall(cjson.decode, raw)
			if decoded and type(report) == "table" then
				recent = date(report) >= start or recent
				add(report)
			end
		end
		if #page < REDIS_PAGE or not recent then
			break
		end
	end
	self.clusterstore:close()
end

-- Same shape as the web UI action, so both pages share one script
function attackmap:statistics(period)
	period = tonumber(period)
	if not period or not RANGES[period] then
		period = DEFAULT_RANGE
	end
	local now = ngx.now()
	local start = now - period * 60
	local reports, seen = {}, {}
	local function add(report)
		local id = report.id
		if report.security_mode == "detect" or date(report) < start or (id and seen[id]) then
			return
		end
		if id then
			seen[id] = true
		end
		reports[#reports + 1] = report
	end
	-- Memory also has the last seconds, not sent to Redis yet
	local store = datastore:new(ngx.shared.metrics_datastore)
	for _, key in ipairs(store:keys()) do
		if key:match("^requests_%d+$") then
			local ok, list = pcall(cjson.decode, (store:get(key)))
			for _, report in ipairs(ok and type(list) == "table" and list or {}) do
				add(report)
			end
		end
	end
	if self.use_redis then
		self:read_redis(start, add)
	end
	table.sort(reports, function(a, b)
		return date(a) > date(b)
	end)

	local step, bars = RANGES[period] * 60, {}
	local count = period / RANGES[period]
	for i = 1, count do
		bars[i] = 0
	end
	for _, report in ipairs(reports) do
		local i = count - math.min(count - 1, math.max(0, math.floor((now - date(report)) / step)))
		bars[i] = bars[i] + 1
	end

	local attacks = setmetatable({}, cjson.array_mt)
	for i = 1, math.min(#reports, MAX_LATEST) do
		attacks[i] = {}
		for _, field in ipairs(FIELDS) do
			attacks[i][field] = text(reports[i], field)
		end
	end
	local tops = {}
	for _, field in ipairs(COUNTED) do
		tops[field] = top(reports, field)
	end
	return {
		range = period,
		total = #reports,
		oldest = reports[1] and date(reports[#reports]) or 0,
		bars = bars,
		top = tops,
		attacks = attacks,
	}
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
	local data = self:statistics()
	data.target = { tonumber(lon) or 0, tonumber(lat) or 0 }
	data.live = "/attackmap-assets/data"
	local initial = cjson.encode(data)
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
			return cjson.encode({ data = self:statistics(ngx.var.arg_range) })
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
