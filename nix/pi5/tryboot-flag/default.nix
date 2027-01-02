# The tryboot-flag module (./tryboot-flag.c), built for one kernel.
{
  stdenv,
  kernel,
}:
stdenv.mkDerivation {
  pname = "tryboot-flag";
  version = kernel.version;
  src = ./.;
  nativeBuildInputs = kernel.moduleBuildDependencies;
  buildPhase = ''
    make -C ${kernel.dev}/lib/modules/${kernel.modDirVersion}/build M=$PWD modules
  '';
  installPhase = ''
    install -D -m 444 tryboot-flag.ko $out/lib/modules/${kernel.modDirVersion}/extra/tryboot-flag.ko
  '';
}
