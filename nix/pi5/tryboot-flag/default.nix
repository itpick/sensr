# The tryboot-flag module (./tryboot-flag.c), built for one kernel.
{
  stdenv,
  kernel,
  kernelModuleMakeFlags,
}:
stdenv.mkDerivation {
  pname = "tryboot-flag";
  version = kernel.version;
  src = ./.;
  nativeBuildInputs = kernel.moduleBuildDependencies;
  # kernelModuleMakeFlags carries nixpkgs' module-signing rule: installing
  # writes the tryboot-flag.ko.cer that aggregateModules expects.
  makeFlags = kernelModuleMakeFlags ++ [
    "-C"
    "${kernel.dev}/lib/modules/${kernel.modDirVersion}/build"
    "M=$(PWD)"
    "INSTALL_MOD_PATH=${placeholder "out"}"
    "INSTALL_MOD_DIR=extra"
    "DEPMOD=true"
  ];
  buildFlags = [ "modules" ];
  installTargets = [ "modules_install" ];
  # only this module: depmod's indexes come from the system's module set
  postInstall = ''
    rm -f $out/lib/modules/${kernel.modDirVersion}/modules.*
  '';
}
