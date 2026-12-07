# Homebrew formula for proton-bridge-mcp, the full build (read-only by default, opt-in triage mode).
# This repository is its own tap:
#
#   brew tap edelmann-dev/proton-bridge-mcp https://github.com/edelmann-dev/proton-bridge-mcp
#   brew trust --formula edelmann-dev/proton-bridge-mcp/proton-bridge-mcp
#   brew install proton-bridge-mcp
#
# The read-only build, which contains no write code at all, is the proton-bridge-mcp-readonly formula.
#
# Source: the public repository at the release tag (tags are immutable by ruleset). Dependencies come from the
# committed, hash-pinned uv.lock, so what CI tested is what gets installed. The release workflow bumps both
# version lines.
class ProtonBridgeMcp < Formula
  desc "Local MCP server for Proton Mail via Proton Mail Bridge (read-only by default)"
  homepage "https://github.com/edelmann-dev/proton-bridge-mcp"
  url "https://github.com/edelmann-dev/proton-bridge-mcp.git",
      tag: "v0.2.0"
  version "0.2.0"
  license "MIT"

  depends_on "uv" => :build
  depends_on :macos
  depends_on "python@3.14"

  def install
    python = Formula["python@3.14"].opt_bin/"python3.14"
    ENV["UV_CACHE_DIR"] = (buildpath/".uv-cache").to_s
    ENV["UV_PYTHON_DOWNLOADS"] = "never"
    ENV["UV_NO_CONFIG"] = "1"
    ENV["UV_PROJECT_ENVIRONMENT"] = libexec.to_s
    system "uv", "sync", "--frozen", "--no-dev", "--no-editable", "--compile-bytecode",
           "--package", "proton-bridge-mcp", "--python", python
    # Start Python isolated (-I): PYTHONPATH and the user site directory can't load code into the server.
    (bin/"proton-bridge-mcp").write <<~SH
      #!/bin/sh
      exec "#{libexec}/bin/python" -I -m proton_bridge_mcp_triage "$@"
    SH
    (bin/"proton-bridge-mcp").chmod 0755
  end

  def caveats
    <<~EOS
      Set up once in a terminal (needs Proton Mail Bridge running):
        proton-bridge-mcp setup
      Then register it with Claude; see the README.
      For a build without any write code, install proton-bridge-mcp-readonly instead.
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/proton-bridge-mcp --version")
  end
end
