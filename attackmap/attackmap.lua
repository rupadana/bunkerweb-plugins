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
local REDIS_PAGE = 500
local BATCH = 500
-- Position of the summary in the list of reports: last report counted, newest date counted, generation of the counters
local CURSOR = "{attackmap}:cursor"
-- Values kept per bucket and list, so a flood from many IPs cannot fill Redis
local MAX_VALUES = 5000
-- Adds counts to the summary, only if nobody else did since the cursor was read. Counters and cursor move together.
local ADD_SCRIPT = [==[
if (redis.call("GET", KEYS[1]) or "") ~= ARGV[1] then return 0 end
for key, bucket in pairs(cjson.decode(ARGV[3])) do
	redis.call("HINCRBY", key, "total", bucket.total)
	local oldest = tonumber(redis.call("HGET", key, "oldest"))
	if not oldest or bucket.oldest < oldest then redis.call("HSET", key, "oldest", string.format("%.3f", bucket.oldest)) end
	redis.call("EXPIRE", key, bucket.ttl)
	for field, counts in pairs(bucket.top) do
		local list = key .. ":" .. field
		for value, count in pairs(counts) do redis.call("ZINCRBY", list, count, value) end
		redis.call("ZREMRANGEBYRANK", list, 0, -tonumber(ARGV[4]) - 1)
		redis.call("EXPIRE", list, bucket.ttl)
	end
end
redis.call("SET", KEYS[1], ARGV[2])
return 1
]==]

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

local function read(name)
	local file = assert(io.open(ROOT .. name, "rb"))
	local content = file:read("*a")
	file:close()
	return content
end

-- Gives the reports in Redis to visit(), newest first, until it returns true. Needs an open connection.
function attackmap:walk(visit)
	local key = rediskeys.reports(self.clusterstore.cluster_mode, {})[1]
	local seen, before, offset, size = {}, {}, 0, 50
	while true do
		-- Counted from the end: reports added meanwhile only make a page overlap the one before
		local page, err = self.clusterstore:call("lrange", key, -offset - size, -offset - 1)
		if not page then
			return false, err
		end
		for i = #page, 1, -1 do
			local ok, report = pcall(cjson.decode, page[i])
			if ok and type(report) == "table" and report.id and not seen[report.id] and not before[report.id] then
				seen[report.id] = true
				if visit(report) then
					return true
				end
			end
		end
		if #page < size then
			return true
		end
		offset, size, before, seen = offset + size, REDIS_PAGE, seen, {}
	end
end

-- Counters to add for some reports: { [key] = { total, oldest, ttl, top = { [field] = { [value] = count } } } }
local function count_reports(reports, generation)
	local buckets, now = {}, ngx.now()
	for _, report in ipairs(reports) do
		for period, minutes in pairs(RANGES) do
			local step = minutes * 60
			local id = math.floor(report.date / step)
			local ttl = math.ceil((id + 2) * step + period * 60 - now)
			if ttl > 0 then
				local key = string.format("{attackmap}:%s:%d:%d", generation, period, id)
				local bucket = buckets[key]
				if not bucket then
					bucket = { total = 0, oldest = report.date, ttl = ttl, top = {} }
					for _, field in ipairs(COUNTED) do
						bucket.top[field] = {}
					end
					buckets[key] = bucket
				end
				bucket.total = bucket.total + 1
				bucket.oldest = math.min(bucket.oldest, report.date)
				for _, field in ipairs(COUNTED) do
					local counts = bucket.top[field]
					counts[report[field]] = (counts[report[field]] or 0) + 1
				end
			end
		end
	end
	return buckets
end

-- Adds the reports that arrived since the last run to the summary. The first run counts everything Redis holds.
function attackmap:summarize()
	local raw, err = self.clusterstore:call("get", CURSOR)
	if not raw then
		return false, err
	end
	raw = type(raw) == "string" and raw or ""
	local cursor = raw ~= "" and cjson.decode(raw) or { date = 0, generation = string.format("%d", ngx.now()) }
	-- Read newest first, so reports before the last one counted are never read again.
	-- Kept as strings: the first run can hold hundreds of thousands of them.
	local lines, last, newest, found, ok = {}, nil, cursor.date, false, nil
	ok, err = self:walk(function(report)
		found = report.id == cursor.id
		if found then
			return true
		end
		last = last or report.id
		newest = math.max(newest, date(report))
		if report.security_mode ~= "detect" then
			local values = { report.id, date(report) }
			for _, field in ipairs(COUNTED) do
				values[#values + 1] = text(report, field)
			end
			lines[#lines + 1] = table.concat(values, "\1")
		end
	end)
	if not ok then
		return false, err
	elseif not last then
		return true
	end
	-- Counted oldest first and in small batches, each one moving the cursor: Redis also answers the ban checks of
	-- every visitor, so it must never be busy for long
	local first = #lines
	repeat
		local reports, id = {}, last
		for i = first, math.max(1, first - BATCH + 1), -1 do
			local values = {}
			for value in (lines[i] .. "\1"):gmatch("([^\1]*)\1") do
				values[#values + 1] = value
			end
			local report = { date = tonumber(values[2]) }
			for n, field in ipairs(COUNTED) do
				report[field] = values[n + 2] or ""
			end
			-- The last report counted is gone when Redis lost its list: BunkerWeb then sends again some it already sent
			if found or report.date > cursor.date then
				reports[#reports + 1] = report
			end
			id = values[1]
		end
		first = first - BATCH
		local moved = cjson.encode({ id = first > 0 and id or last, date = newest, generation = cursor.generation })
		local buckets = cjson.encode(count_reports(reports, cursor.generation))
		ok, err = self.clusterstore:call("eval", ADD_SCRIPT, 1, CURSOR, raw, moved, buckets, MAX_VALUES)
		if ok ~= 1 then
			-- 0: another instance was faster, it did the work
			return ok == 0, err
		end
		raw = moved
	until first <= 0
	return true
end

-- Runs every 5 seconds in each worker, one is enough
function attackmap:timer()
	if ngx.worker.id() ~= 0 or not self.use_redis then
		return self:ret(true, "nothing to do")
	end
	if self.variables["USE_ATTACKMAP"] ~= "yes" and not utils.has_variable("ATTACKMAP_PUBLIC", "yes") then
		return self:ret(true, "attack map not used")
	end
	local ok, err = self.clusterstore:connect()
	if not ok then
		return self:ret(false, "can't connect to redis : " .. err)
	end
	ok, err = self:summarize()
	self.clusterstore:close()
	return self:ret(ok, ok and "summary updated" or "can't update the summary : " .. tostring(err))
end

local function newest_first(a, b)
	return date(a) > date(b)
end

-- Blocks still in the memory of this instance, for when Redis is not used
local function from_memory(start)
	local reports = {}
	local store = datastore:new(ngx.shared.metrics_datastore)
	for _, key in ipairs(store:keys()) do
		if key:match("^requests_%d+$") then
			local ok, list = pcall(cjson.decode, (store:get(key)))
			for _, report in ipairs(ok and type(list) == "table" and list or {}) do
				if report.security_mode ~= "detect" and date(report) >= start then
					reports[#reports + 1] = report
				end
			end
		end
	end
	table.sort(reports, newest_first)
	return reports
end

-- Runs read_function with an open connection. Returns nil when Redis is not used or fails.
function attackmap:from_redis(read_function)
	if not self.use_redis then
		return nil
	end
	local ok, err = self.clusterstore:connect(true)
	local result
	if ok then
		result, err = read_function()
		self.clusterstore:close()
	end
	if not result and err then
		self.logger:log(ERR, "can't read redis, using memory only : " .. tostring(err))
	end
	return result
end

-- The two answers below have the same shape as those of ui/actions.py, so both pages share one script.
-- The most recent blocks, with their details.
function attackmap:latest(period)
	local start = ngx.now() - period * 60
	local reports = self:from_redis(function()
		local found = {}
		local ok, err = self:walk(function(report)
			if date(report) < start then
				return true
			elseif report.security_mode ~= "detect" then
				found[#found + 1] = report
			end
			return #found >= MAX_LATEST
		end)
		table.sort(found, newest_first)
		return ok and found, err
	end) or from_memory(start)
	local attacks = setmetatable({}, cjson.array_mt)
	for i = 1, math.min(#reports, MAX_LATEST) do
		attacks[i] = {}
		for _, field in ipairs(FIELDS) do
			attacks[i][field] = text(reports[i], field)
		end
	end
	return { range = period, attacks = attacks }
end

-- Counts over the whole period
function attackmap:statistics(period)
	local now = ngx.now()
	local step = RANGES[period] * 60
	local count = period * 60 / step
	local summary = self:from_redis(function()
		local newest = math.floor(now / step)
		local raw, err = self.clusterstore:call("eval", read("ui/summary.lua"), 1, CURSOR, period, newest, count, MAX_RANK)
		-- Null until the first run of the timer
		return type(raw) == "string" and cjson.decode(raw), not raw and err
	end)
	if summary then
		summary.range = period
		return summary
	end

	local reports, bars, tops = from_memory(now - period * 60), {}, {}
	for i = 1, count do
		bars[i] = 0
	end
	for _, report in ipairs(reports) do
		local i = count - math.min(count - 1, math.max(0, math.floor((now - date(report)) / step)))
		bars[i] = bars[i] + 1
	end
	for _, field in ipairs(COUNTED) do
		tops[field] = top(reports, field)
	end
	return {
		range = period,
		total = #reports,
		oldest = reports[1] and date(reports[#reports]) or 0,
		bars = bars,
		top = tops,
	}
end

-- ponytail: fills the few Jinja expressions of the web UI template, the test fails if a new one is added there only
function attackmap:page()
	local lat, lon = (self.variables["ATTACKMAP_TARGET"] or ""):match("^([^,]+),([^,]+)$")
	local data = self:statistics(DEFAULT_RANGE)
	data.target = { tonumber(lon) or 0, tonumber(lat) or 0 }
	data.live = "/attackmap-assets/"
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
	if part == "data" or part == "latest" then
		content_type = "application/json"
		build = function()
			local period = tonumber(ngx.var.arg_range)
			period = RANGES[period or 0] and period or DEFAULT_RANGE
			return cjson.encode({ data = part == "latest" and self:latest(period) or self:statistics(period) })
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
