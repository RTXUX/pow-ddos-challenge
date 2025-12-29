-- Minimal assertion harness.
--
-- Deliberately dependency-free: these specs run under the stock `resty` CLI so
-- that `make test-unit` works against any OpenResty install without an extra
-- rock or a CPAN toolchain.

local M = { passed = 0, failed = 0, group = "" }

local function fail(msg)
    M.failed = M.failed + 1
    io.write("not ok - ", M.group, ": ", msg, "\n")
end

local function pass()
    M.passed = M.passed + 1
end

function M.section(name)
    M.group = name
    io.write("# ", name, "\n")
end

local function repr(v)
    if type(v) == "table" then
        local parts = {}
        for i = 1, #v do parts[i] = tostring(v[i]) end
        return "{" .. table.concat(parts, ",") .. "}"
    end
    return tostring(v)
end

function M.eq(got, want, msg)
    if got == want then return pass() end
    fail(string.format("%s\n    got:  %s\n    want: %s", msg, repr(got), repr(want)))
end

function M.ok(got, msg)
    if got then return pass() end
    fail(msg .. "\n    got: " .. repr(got))
end

function M.is_nil(got, msg)
    if got == nil then return pass() end
    fail(msg .. "\n    expected nil, got: " .. repr(got))
end

function M.list_eq(got, want, msg)
    if type(got) ~= "table" then
        return fail(msg .. "\n    not a table: " .. repr(got))
    end
    if #got ~= #want then
        return fail(string.format("%s\n    length %d != %d\n    got: %s", msg, #got, #want, repr(got)))
    end
    for i = 1, #want do
        if got[i] ~= want[i] then
            return fail(string.format("%s\n    index %d: %s != %s", msg, i, repr(got[i]), repr(want[i])))
        end
    end
    pass()
end

function M.finish()
    io.write(string.format("\n1..%d\n", M.passed + M.failed))
    io.write(string.format("# passed %d, failed %d\n", M.passed, M.failed))
    if M.failed > 0 then os.exit(1) end
end

return M
