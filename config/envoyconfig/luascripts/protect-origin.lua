-- Pomerium serves its own endpoints (such as /.pomerium/callback/, whose URL
-- carries session credentials) from the same origin as the upstream. This
-- filter disables browser features that would let an upstream observe requests
-- made to those endpoints:
--
--   - Service workers can intercept navigations anywhere in their scope.
--   - Network Error Logging (NEL) can report the URL of every request made to
--     the origin to a server chosen by the upstream.

function envoy_on_request(request_handle)
    -- Browsers always send this header when fetching a service worker script,
    -- and page scripts can neither set it to another value nor remove it.
    if request_handle:headers():get("service-worker") ~= "script" then
        return
    end

    -- Block by default, including for requests which don't match any route.
    if request_handle:metadata():get("allow_service_workers") then
        return
    end

    request_handle:respond(
        { [":status"] = "403", ["content-type"] = "text/plain; charset=UTF-8" },
        "Forbidden: service workers are not allowed for this route\n"
    )
end

function envoy_on_response(response_handle)
    -- NEL headers from the upstream have been removed by the router, so any
    -- which remain were set by the Pomerium configuration. Otherwise tell the
    -- browser to discard any policy it previously stored for this origin.
    local headers = response_handle:headers()
    if headers:get("nel") == nil then
        headers:replace("nel", '{"max_age":0}')
    end
end
