-- Runs inside Redis for both pages. KEYS[1]: cursor, ARGV: period, newest bucket, buckets, max values per list.
-- ponytail: merges the most frequent values of each bucket. Totals are exact, a value that never made the top of a bucket is not listed.
local cursor = redis.call("GET", KEYS[1])
if not cursor then
	return false
end
local prefix = "{attackmap}:" .. cjson.decode(cursor).generation .. ":" .. ARGV[1] .. ":"
local newest, count, max = tonumber(ARGV[2]), tonumber(ARGV[3]), tonumber(ARGV[4])
local bars, top, total, oldest = {}, {}, 0, 0
for i = 1, count do
	local key = prefix .. string.format("%d", newest - count + i)
	bars[i] = tonumber(redis.call("HGET", key, "total") or 0)
	total = total + bars[i]
	if oldest == 0 then
		oldest = tonumber(redis.call("HGET", key, "oldest") or 0)
	end
end
for _, field in ipairs({ "country", "ip", "server_name", "reason" }) do
	local counts, values = {}, {}
	for i = 1, count do
		local list = redis.call("ZREVRANGE", prefix .. string.format("%d", newest - count + i) .. ":" .. field, 0, max - 1, "WITHSCORES")
		for j = 1, #list, 2 do
			if not counts[list[j]] then
				counts[list[j]] = 0
				values[#values + 1] = list[j]
			end
			counts[list[j]] = counts[list[j]] + tonumber(list[j + 1])
		end
	end
	table.sort(values, function(a, b)
		return counts[a] > counts[b]
	end)
	top[field] = {}
	for i = 1, math.min(#values, max) do
		top[field][values[i]] = counts[values[i]]
	end
end
return cjson.encode({ bars = bars, total = total, oldest = oldest, top = top })
