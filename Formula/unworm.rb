class Unworm < Formula
  desc "Local-only incident kit for machines hit by credential-stealing worms"
  homepage "https://github.com/dibun75/unworm"
  url "https://static.crates.io/crates/unworm/unworm-0.5.0.crate"
  sha256 "b9ec97ee6e823ab70973140b30edf27331075071d800535293085d7c5b8322bb"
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
