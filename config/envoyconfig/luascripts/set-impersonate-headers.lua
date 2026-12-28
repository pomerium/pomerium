-- Sets the Kubernetes impersonation headers that authorize passes in ext_authz
-- dynamic metadata. Kubernetes treats each Impersonate-Group header as a single
-- group name, but ext_authz can only join repeated headers with commas, so each
-- group is added as a separate header.
function envoy_on_request(request_handle)
    local ext_authz = request_handle:streamInfo():dynamicMetadata():get("envoy.filters.http.ext_authz")
    if ext_authz == nil then
        return
    end

    local headers = request_handle:headers()

    local user = ext_authz["pomerium_impersonate_user"]
    if user ~= nil then
        headers:replace("impersonate-user", user)
    end

    local groups = ext_authz["pomerium_impersonate_groups"]
    if groups ~= nil then
        headers:remove("impersonate-group")
        for _, group in ipairs(groups) do
            headers:add("impersonate-group", group)
        end
    end
end

function envoy_on_response(response_handle) end
