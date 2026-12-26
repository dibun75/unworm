class Unworm < Formula
  desc "Local-only incident kit for machines hit by credential-stealing worms"
  homepage "https://github.com/dibun75/unworm"
  url "https://static.crates.io/crates/unworm/unworm-0.2.0.crate"
  sha256 "09e9a55840bd7f934960df808d45fa93fdf04b1df308dcac6ab8ff9ec381f5f0"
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
