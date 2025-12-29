-- Solves a challenge from the command line.
--
--   resty t/solve.lua <challenge>
--
-- Prints the winning nonce. Used by the integration suite so the tests
-- exercise the same verification path a browser would, rather than a
-- server-side shortcut.

local crypto    = require "pow.crypto"
local challenge = require "pow.challenge"

local str = arg[1]
if not str then
    io.stderr:write("usage: solve.lua <challenge>\n")
    os.exit(2)
end

local _, bits, rid = str:match("^c1%.(%d+)%.(%d+)%.([A-Za-z0-9_%-]+)%.")
bits = tonumber(bits)
if not rid or not bits then
    io.stderr:write("unparsable challenge: ", str, "\n")
    os.exit(2)
end

for n = 0, 0xFFFFFFFF do
    local nonce = string.format("%08x", n)
    if crypto.has_leading_zero_bits(crypto.sha256(rid .. nonce), bits) then
        io.write(nonce)
        os.exit(0)
    end
end

io.stderr:write("nonce space exhausted\n")
os.exit(1)
