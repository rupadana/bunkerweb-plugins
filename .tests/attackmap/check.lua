-- Runs attackmap:statistics() on /tmp/reports.json for each of PERIODS, with the nginx parts replaced.
-- BunkerWeb has no Lua interpreter of its own, so check.py runs this while an nginx without any server starts.
local now = tonumber(os.getenv("NOW"))
ngx = { ERR = 1, shared = {}, now = function() return now end }
local cjson = require "cjson"
local reports = io.open("/tmp/reports.json"):read("*a")
package.loaded["middleclass"] = function() return {} end
package.loaded["bunkerweb.plugin"] = {}
package.loaded["bunkerweb.utils"] = {}
package.loaded["bunkerweb.rediskeys"] = {}
package.loaded["bunkerweb.datastore"] = {
	new = function()
		return {
			keys = function() return { "requests_0", "other" } end,
			get = function() return reports end,
		}
	end,
}
local map = dofile("/etc/bunkerweb/plugins/attackmap/attackmap.lua")
for period in os.getenv("PERIODS"):gmatch("%d+") do
	local data = map:statistics(tonumber(period))
	data.attacks = map:latest(tonumber(period)).attacks
	io.stdout:write(cjson.encode(data), "\n")
end
os.exit(0)
