# Homebrew formula for proton-bridge-mcp-readonly, the read-only build: it contains no write code at all, and no
# setting can enable writes. This repository is its own tap:
#
#   brew tap edelmann-dev/proton-bridge-mcp https://github.com/edelmann-dev/proton-bridge-mcp
#   brew trust --formula edelmann-dev/proton-bridge-mcp/proton-bridge-mcp-readonly
#   brew install proton-bridge-mcp-readonly
#
# Source: the public repository at the release tag (tags are immutable by ruleset). Only the read-only package and
# its dependencies are installed, from the committed, hash-pinned uv.lock. The release workflow bumps both version
# lines.
class ProtonBridgeMcpReadonly < Formula
  desc "Read-only MCP server for Proton Mail via Proton Mail Bridge (no write code)"
  homepage "https://github.com/edelmann-dev/proton-bridge-mcp"
  url "https://github.com/edelmann-dev/proton-bridge-mcp.git",
      tag: "v0.1.3"
  version "0.1.3"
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
           "--package", "proton-bridge-mcp-readonly", "--python", python
    # Start Python isolated (-I): PYTHONPATH and the user site directory can't load code into the server.
    (bin/"proton-bridge-mcp-readonly").write <<~SH
      #!/bin/sh
      exec "#{libexec}/bin/python" -I -m proton_bridge_mcp "$@"
    SH
    (bin/"proton-bridge-mcp-readonly").chmod 0755
  end

  def caveats
    <<~EOS
      Set up once in a terminal (needs Proton Mail Bridge running):
        proton-bridge-mcp-readonly setup
      Then register it with Claude; see the README.
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/proton-bridge-mcp-readonly --version")
    # The read-only build installs no write code: the triage package must not be importable.
    assert_equal "absent", shell_output("#{libexec}/bin/python -I -c 'import importlib.util as u; " \
                                        "print(\"absent\" if u.find_spec(\"proton_bridge_mcp_triage\") is None else \"present\")'").strip
  end
end
