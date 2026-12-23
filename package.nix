{
  lib,
  stdenvNoCC,
  python3,
  qrencode,
  cacert,
  makeWrapper,
}:
let
  runtimeDeps =
    ps: with ps; [
      cryptography
      zxing-cpp
      pillow
    ];
  python = python3.withPackages runtimeDeps;
  testPython = python3.withPackages (ps: runtimeDeps ps ++ [ ps.pytest ]);
  caBundle = "${cacert}/etc/ssl/certs/ca-bundle.crt";
in
stdenvNoCC.mkDerivation {
  pname = "pix";
  version = "0.1.0";

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./pix.py
      ./test_pix.py
    ];
  };

  nativeBuildInputs = [ makeWrapper ];

  dontConfigure = true;
  dontBuild = true;

  # The test suite runs local TLS servers on the loopback interface.
  __darwinAllowLocalNetworking = true;

  doCheck = true;
  nativeCheckInputs = [ qrencode ];
  checkPhase = ''
    runHook preCheck
    export SSL_CERT_FILE=${caBundle}
    ${testPython.interpreter} -B test_pix.py -q -p no:cacheprovider
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    install -Dm755 pix.py $out/libexec/pix/pix.py
    # Replace the `uv run --script` shebang with the Nix-provided interpreter.
    sed -i '1c #!${python.interpreter}' $out/libexec/pix/pix.py
    # Not SSL_CERT_FILE: it would replace the system CA file. pix reads this bundle only
    # when the system CA file/dir hold no certificates (e.g. macOS, or a bare container).
    makeWrapper $out/libexec/pix/pix.py $out/bin/pix \
      --prefix PATH : ${lib.makeBinPath [ qrencode ]} \
      --set-default PIX_FALLBACK_CA_FILE ${caBundle}
    runHook postInstall
  '';

  doInstallCheck = true;
  installCheckPhase = ''
    runHook preInstallCheck
    code=$($out/bin/pix encode --key 123e4567-e12b-12d1-a456-426655440000 \
      --name "Fulano de Tal" --city BRASILIA -o qr.png)
    [ "$code" = "00020126580014br.gov.bcb.pix0136123e4567-e12b-12d1-a456-4266554400005204000053039865802BR5913Fulano de Tal6008BRASILIA62070503***63041D3D" ]
    $out/bin/pix decode --offline --image qr.png | grep -q '^name: Fulano de Tal$'
    runHook postInstallCheck
  '';

  passthru = { inherit python testPython; };

  meta = {
    description = "Encode and decode Brazilian Pix BR Codes, verifying dynamic payloads";
    mainProgram = "pix";
    platforms = lib.platforms.unix;
  };
}
