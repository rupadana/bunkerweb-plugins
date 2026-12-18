local class = require "middleclass"
local plugin = require "bunkerweb.plugin"

local errorpages = class("errorpages", plugin)

local ngx = ngx
local decode_base64 = ngx.decode_base64

function errorpages:initialize(ctx)
	plugin.initialize(self, "errorpages", ctx)
end

function errorpages:content(code)
	local html = self.variables["ERRORPAGES_" .. code .. "_HTML"] or ""
	-- An uploaded file may arrive base64-encoded. HTML always has a "<", so it never looks like base64.
	local compact = html:gsub("%s", "")
	if compact:match("^[%w+/]+=*$") then
		html = decode_base64(compact) or html
	end
	ngx.header["Content-Type"] = "text/html; charset=utf-8"
	ngx.header["Cache-Control"] = "no-cache, no-store, must-revalidate"
	ngx.header["X-Content-Type-Options"] = "nosniff"
	-- Inline CSS and data:/https images work, scripts never run: a pasted page cannot become XSS on the site
	ngx.header["Content-Security-Policy"] =
		"default-src 'none'; style-src 'unsafe-inline' https:; img-src data: https:; font-src data: https:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
	ngx.print(html)
	return self:ret(true, "custom " .. code .. " page sent")
end

return errorpages
