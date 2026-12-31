class Unworm < Formula
  desc "Local-only incident kit for machines hit by credential-stealing worms"
  homepage "https://github.com/dibun75/unworm"
  url "https://static.crates.io/crates/unworm/unworm-0.4.1.crate"
  sha256 "0e4f06edd4bd31bbccd1e397c33044f79b32c044ac4a4c57cb9397d733346e0d"
  license "Apache-2.0"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args
  end

  test do
    (testpath/".npmrc").write "NOT-A-REAL-TOKEN"
    output = shell_output("#{bin}/unworm inventory --home #{testpath}")
    assert_match "1 possible credential location", output
    refute_match "NOT-A-REAL-TOKEN", output
  end
end
