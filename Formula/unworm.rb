class Unworm < Formula
  desc "Local-only incident kit for machines hit by credential-stealing worms"
  homepage "https://github.com/dibun75/unworm"
  url "https://static.crates.io/crates/unworm/unworm-0.4.0.crate"
  sha256 "f663c0ae918a6649d3a2cb0165d29a6410023cc43057edd500cd4defc7134a74"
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
