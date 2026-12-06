# Homebrew formula for proton-bridge-mcp. This repository is its own tap:
#
#   brew tap edelmann-dev/proton-bridge-mcp https://github.com/edelmann-dev/proton-bridge-mcp
#   brew install proton-bridge-mcp
#
# The repo is private, so the source comes from a git clone (which uses your
# own git credentials) rather than a release tarball (which would need a token).
# Dependencies are installed from the committed, hash-pinned uv.lock, so what
# CI tested is what gets installed. release-please bumps the two version lines.
class ProtonBridgeMcp < Formula
  desc "Local MCP server for Proton Mail via Proton Mail Bridge (read-only by default)"
  homepage "https://github.com/edelmann-dev/proton-bridge-mcp"
  url "https://github.com/edelmann-dev/proton-bridge-mcp.git",
      tag: "v0.0.0" # x-release-please-version
  version "0.0.0" # x-release-please-version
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
    system "uv", "sync", "--frozen", "--no-dev", "--no-editable", "--compile-bytecode", "--python", python
    bin.install_symlink libexec/"bin/proton-bridge-mcp"
  end

  def caveats
    <<~EOS
      Set up once in a terminal (needs Proton Mail Bridge running):
        proton-bridge-mcp setup
      Then register it with Claude; see the README.
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/proton-bridge-mcp --version")
  end
end
