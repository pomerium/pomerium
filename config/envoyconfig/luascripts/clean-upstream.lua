-- Cookie names are HTTP tokens (RFC 6265 section 4.1.1). Allow space and
-- tab around the name, as Go does. Drop malformed names instead of guessing
-- which other whitespace an upstream might trim. Leave values untouched.
local function keep_app_cookies(kept, cookie_name, field)
    for pair in field:gmatch("[^;]+") do
        pair = pair:gsub("^[ \t]+", "")
        local name = pair:match("^([A-Za-z0-9!#$%%&'*+%.%^_`|~%-]+)[ \t]*=")
        if name and name ~= cookie_name then
            kept[#kept + 1] = pair
        end
    end
end

function envoy_on_request(request_handle)
    local cookie_name = request_handle:metadata():get("remove_pomerium_cookie")
    if not cookie_name then
        return
    end

    -- headers:get joins repeated fields with commas, which are not cookie separators.
    local headers = request_handle:headers()
    local count = headers:getNumValues("cookie")
    if count == 0 then
        return
    end

    local kept = {}
    for i = 0, count - 1 do
        keep_app_cookies(kept, cookie_name, headers:getAtIndex("cookie", i))
    end
    headers:remove("cookie")
    if #kept > 0 then
        headers:add("cookie", table.concat(kept, "; "))
    end
end

function envoy_on_response(response_handle) end
