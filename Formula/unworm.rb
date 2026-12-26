class Unworm < Formula
  desc "Local-only incident kit for machines hit by credential-stealing worms"
  homepage "https://github.com/dibun75/unworm"
  url "https://static.crates.io/crates/unworm/unworm-0.1.1.crate"
  sha256 "a646cb6caea66138f491d5b8f9ae398d2354a960715abdd96d79540b64fb0263"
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
