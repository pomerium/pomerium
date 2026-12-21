-- This filter rejects requests whose URL path contains a semicolon, either
-- literally (";") or percent-encoded ("%3B" or "%3b"). Some upstreams (e.g.
-- Java servlet containers) treat ";" as the start of a path parameter and
-- remove it before resolving the path, so the path they serve can differ from
-- the path used to select the route and evaluate policy.

function envoy_on_request(request_handle)
    local path = request_handle:headers():get(":path")
    if path == nil then
        return
    end

    -- the query string may contain semicolons
    local query_idx = string.find(path, "?", 1, true)
    if query_idx ~= nil then
        path = string.sub(path, 1, query_idx - 1)
    end

    if string.find(path, ";", 1, true) ~= nil or string.find(string.lower(path), "%3b", 1, true) ~= nil then
        request_handle:respond(
            { [":status"] = "400", ["content-type"] = "text/plain; charset=UTF-8" },
            "Bad Request: semicolons are not allowed in the path\n"
        )
    end
end

function envoy_on_response(response_handle)
    -- unused
end
