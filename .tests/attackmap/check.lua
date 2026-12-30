-- Runs attackmap:statistics() on /tmp/reports.json for each of PERIODS, with the nginx parts replaced.
-- BunkerWeb has no Lua interpreter of its own, so check.py runs this while an nginx without any server starts.
local now = tonumber(os.getenv("NOW"))
ngx = { ERR = 1, shared = {}, now = function() return now end }
local cjson = require "cjson"
local reports = io.open("/tmp/reports.json"):read("*a")
local rows, memory = cjson.decode(reports), reports
package.loaded["middleclass"] = function() return {} end
package.loaded["bunkerweb.plugin"] = {}
package.loaded["bunkerweb.utils"] = {}
package.path = "/usr/share/bunkerweb/lua/?.lua;" .. package.path
package.loaded["bunkerweb.datastore"] = {
	new = function()
		return {
			keys = function() return { "requests_0", "other" } end,
			get = function() return memory end,
		}
	end,
}
local map = dofile("/etc/bunkerweb/plugins/attackmap/attackmap.lua")
local function run()
	for period in os.getenv("PERIODS"):gmatch("[^,]+") do
		io.stdout:write(cjson.encode(map:statistics(period)), "\n")
	end
end
run()
-- Redis: everything, oldest first, and the 3 newest also still in memory
memory = cjson.encode({ rows[1], rows[2], rows[3] })
map.use_redis = true
map.clusterstore = {
	connect = function() return true end,
	close = function() end,
	call = function(_, method, key, first, last)
		assert(method == "lrange" and key == "requests")
		local page = {}
		for i = first, last do
			local row = rows[-i]
			if row then page[#page + 1] = cjson.encode(row) end
		end
		return page
	end,
}
run()
os.exit(0)
