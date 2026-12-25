class Unworm < Formula
  desc "Local-only incident kit for machines hit by credential-stealing worms"
  homepage "https://crates.io/crates/unworm"
  url "https://static.crates.io/crates/unworm/unworm-0.0.1.crate"
  sha256 "3bcf950662f4f0d46be96c21440c41337eb3d99b167ac89ff2f90d917d9feaed"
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
