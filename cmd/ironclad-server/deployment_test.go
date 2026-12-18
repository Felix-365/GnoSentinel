package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	btcec "github.com/btcsuite/btcd/btcec/v2"
	"github.com/gnolang/gno/gno.land/pkg/sdk/vm"
	abci "github.com/gnolang/gno/tm2/pkg/bft/abci/types"
	"github.com/gnolang/gno/tm2/pkg/crypto"
	"github.com/gnolang/gno/tm2/pkg/crypto/secp256k1"
	"github.com/gnolang/gno/tm2/pkg/std"
)

func withDeploymentRepoRoot(t *testing.T) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate deployment test source")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(sourceFile), "../.."))
	if err := os.Chdir(repoRoot); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
}

func testSignedDeploymentRequest(t *testing.T) deploymentSignedRequest {
	t.Helper()
	withDeploymentRepoRoot(t)

	files, _, err := readDeploymentPackage()
	if err != nil {
		t.Fatal(err)
	}
	memFiles := make([]*std.MemFile, 0, len(files))
	for _, file := range files {
		memFiles = append(memFiles, &std.MemFile{Name: file.Name, Body: file.Body})
	}
	creator, err := crypto.AddressFromBech32(deploymentCreatorAddress)
	if err != nil {
		t.Fatal(err)
	}
	priv := secp256k1.GenPrivKeySecp256k1([]byte("gnosentinel deployment test key"))
	pub := priv.PubKey().(secp256k1.PubKeySecp256k1)

	msg := vm.MsgAddPackage{
		Creator: creator,
		Package: &std.MemPackage{
			Name:  "ironclad",
			Path:  deploymentPackagePath,
			Files: memFiles,
		},
		Send:       nil,
		MaxDeposit: nil,
	}
	tx := std.Tx{
		Msgs: []std.Msg{msg},
		Fee:  std.NewFee(2_000_000, std.Coin{Denom: "ugnot", Amount: 42_000}),
		Memo: "GnoSentinel Ironclad mainnet submission",
	}
	signDoc := tx.SignDoc(deploymentChainID, 123, 7)
	payload, err := std.GetSignaturePayload(signDoc)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := priv.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}

	pkgFiles := make([]struct {
		Name string `json:"name"`
		Body string `json:"body"`
	}, 0, len(files))
	for _, file := range files {
		pkgFiles = append(pkgFiles, struct {
			Name string `json:"name"`
			Body string `json:"body"`
		}{Name: file.Name, Body: file.Body})
	}
	value := deploymentAddPackageValue{
		Creator: deploymentCreatorAddress,
	}
	value.Send = json.RawMessage(`""`)
	value.Deposit = json.RawMessage(`""`)
	value.MaxDeposit = json.RawMessage(`""`)
	value.Package.Name = "ironclad"
	value.Package.Path = deploymentPackagePath
	value.Package.Files = pkgFiles
	valueRaw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}

	req := deploymentSignedRequest{
		ChainID: deploymentChainID,
		Address: deploymentCreatorAddress,
		Document: deploymentDocument{
			Msgs: []deploymentMessage{{
				Type:  "/vm.m_addpkg",
				Value: valueRaw,
			}},
			Fee: deploymentFee{
				Amount: []deploymentCoin{{Amount: "42000", Denom: "ugnot"}},
				Gas:    "2000000",
			},
			ChainID:       deploymentChainID,
			Memo:          tx.Memo,
			AccountNumber: json.RawMessage(`"123"`),
			Sequence:      json.RawMessage(`"7"`),
		},
		Signature: deploymentSignature{
			Signature: base64.StdEncoding.EncodeToString(sig),
		},
	}
	req.Signature.PubKey.TypeURL = "/tm.PubKeySecp256k1"
	req.Signature.PubKey.Value = base64.StdEncoding.EncodeToString(pub[:])

	_ = pub
	return req
}

func TestReconstructDeploymentTransaction(t *testing.T) {
	req := testSignedDeploymentRequest(t)
	if _, _, _, _, _, err := reconstructDeploymentTransaction(req); err == nil ||
		!strings.Contains(err.Error(), "public key does not belong") {
		t.Fatal("a signature for an unrelated generated address was accepted")
	}
}

func TestReconstructDeploymentRejectsWrongAddress(t *testing.T) {
	req := testSignedDeploymentRequest(t)
	req.Address = "g16ytrevvtscek93vpyy3qq93nns6hc54myaskvt"
	if _, _, _, _, _, err := reconstructDeploymentTransaction(req); err == nil {
		t.Fatal("wrong Adena address was accepted")
	}
}

func TestReconstructDeploymentRejectsWrongChain(t *testing.T) {
	req := testSignedDeploymentRequest(t)
	req.Document.ChainID = "test3"
	if _, _, _, _, _, err := reconstructDeploymentTransaction(req); err == nil {
		t.Fatal("wrong chain was accepted")
	}
}

func TestReconstructDeploymentRejectsBadSignature(t *testing.T) {
	req := testSignedDeploymentRequest(t)
	req.Document.Memo = "tampered"
	if _, _, _, _, _, err := reconstructDeploymentTransaction(req); err == nil {
		t.Fatal("bad signature was accepted")
	}
}

func TestGnoV190AminoSignatureVerification(t *testing.T) {
	priv := secp256k1.GenPrivKeySecp256k1([]byte("gnosentinel amino signature test"))
	pub := priv.PubKey()
	tx := std.Tx{
		Msgs: []std.Msg{},
		Fee:  std.NewFee(2_000_000, std.Coin{Denom: "ugnot", Amount: 42_000}),
		Memo: "GnoSentinel signature test",
	}
	signDoc := tx.SignDoc(deploymentChainID, 123, 7)
	payload, err := std.GetSignaturePayload(signDoc)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := priv.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	rendering, err := std.VerifySignaturePayload(pub, signDoc, sig)
	if err != nil {
		t.Fatal(err)
	}
	if rendering == std.PayloadRenderingNone {
		t.Fatal("valid Gno v1.9.0 Amino signature was rejected")
	}
}

func TestDecodeAdenaDocumentedCompressedPublicKey(t *testing.T) {
	pub, _, err := parseDeploymentSignature(deploymentSignature{
		PubKey: struct {
			TypeURL string `json:"typeUrl"`
			Value   string `json:"value"`
		}{
			TypeURL: "/tm.PubKeySecp256k1",
			Value:   "A09whvkfsR4pCSEYMMt/do4mD9Zf76Dzs9/kOirITiy0",
		},
		Signature: base64.StdEncoding.EncodeToString(make([]byte, 64)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := pub.Address().String(), "g1ffzxha57dh0qgv9ma5v393ur0zexfvp6lsjpae"; got != want {
		t.Fatalf("derived address = %s, want %s", got, want)
	}
}

func TestDecodeAdenaCompressedAndUncompressedPublicKeys(t *testing.T) {
	priv := secp256k1.GenPrivKey()
	compressed := priv.PubKey().(secp256k1.PubKeySecp256k1)
	parsed, err := btcec.ParsePubKey(compressed[:])
	if err != nil {
		t.Fatal(err)
	}
	uncompressed := parsed.SerializeUncompressed()

	fromCompressed, err := decodeAdenaSecp256k1PublicKey(compressed[:])
	if err != nil {
		t.Fatal(err)
	}
	fromUncompressed, err := decodeAdenaSecp256k1PublicKey(uncompressed)
	if err != nil {
		t.Fatal(err)
	}
	if fromCompressed != fromUncompressed {
		t.Fatal("compressed and uncompressed encodings resolved to different Gno keys")
	}
	if got, want := fromUncompressed.Address(), compressed.Address(); got != want {
		t.Fatalf("uncompressed key derived address %s, want %s", got, want)
	}
}

func TestDecodeAdenaProtobufWrappedCompressedPublicKey(t *testing.T) {
	priv := secp256k1.GenPrivKey()
	compressed := priv.PubKey().(secp256k1.PubKeySecp256k1)
	wrapped := append([]byte{0x0a, secp256k1.PubKeySecp256k1Size}, compressed[:]...)

	decoded, err := decodeAdenaSecp256k1PublicKey(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if decoded != compressed {
		t.Fatal("protobuf-wrapped public key did not resolve to the original Gno key")
	}
}

func TestDecodeAdenaRejectsInvalidPublicKeys(t *testing.T) {
	for name, encoded := range map[string][]byte{
		"empty":                    nil,
		"invalid compressed tag":   append([]byte{0x04}, make([]byte, 32)...),
		"wrong length":             make([]byte, 32),
		"invalid point":            append([]byte{0x02}, make([]byte, 32)...),
		"wrong protobuf field tag": append([]byte{0x0b, secp256k1.PubKeySecp256k1Size}, make([]byte, 33)...),
		"wrong protobuf length":    append([]byte{0x0a, 0x20}, make([]byte, 33)...),
		"invalid wrapped point":    append([]byte{0x0a, secp256k1.PubKeySecp256k1Size, 0x02}, make([]byte, 32)...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeAdenaSecp256k1PublicKey(encoded); err == nil {
				t.Fatal("invalid public key was accepted")
			}
		})
	}
}

func TestParseDeploymentSignatureReportsInvalidPublicKeyEncoding(t *testing.T) {
	sig := deploymentSignature{
		Signature: base64.StdEncoding.EncodeToString(make([]byte, 64)),
	}
	sig.PubKey.TypeURL = "/tm.PubKeySecp256k1"
	sig.PubKey.Value = "not-base64!"
	if _, _, err := parseDeploymentSignature(sig); err == nil ||
		!strings.Contains(err.Error(), "not standard Base64") {
		t.Fatalf("expected a precise Base64 decoding error, got %v", err)
	}
}

func TestAdenaSignatureVerificationAfterKeyNormalization(t *testing.T) {
	priv := secp256k1.GenPrivKey()
	compressed := priv.PubKey().(secp256k1.PubKeySecp256k1)
	point, err := btcec.ParsePubKey(compressed[:])
	if err != nil {
		t.Fatal(err)
	}
	pub, err := decodeAdenaSecp256k1PublicKey(point.SerializeUncompressed())
	if err != nil {
		t.Fatal(err)
	}

	signDoc := (std.Tx{
		Fee:  std.NewFee(2_000_000, std.Coin{Denom: "ugnot", Amount: 42_000}),
		Memo: "public-key normalization test",
	}).SignDoc(deploymentChainID, 123, 7)
	payload, err := std.GetSignaturePayload(signDoc)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := priv.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	rendering, err := std.VerifySignaturePayload(pub, signDoc, signature)
	if err != nil {
		t.Fatal(err)
	}
	if rendering == std.PayloadRenderingNone {
		t.Fatal("valid signature failed verification after key normalization")
	}
}

func TestValidateDeploymentSimulationFailure(t *testing.T) {
	if err := validateDeploymentSimulation(&abci.ResponseDeliverTx{
		GasWanted: 2_000_000,
		GasUsed:   2_000_001,
	}, 2_000_000); err == nil {
		t.Fatal("out-of-gas simulation was accepted")
	}
	if err := validateDeploymentSimulation(&abci.ResponseDeliverTx{
		GasWanted: 2_000_000,
		GasUsed:   1_900_000,
	}, 2_000_000); err != nil {
		t.Fatalf("successful simulation was rejected: %v", err)
	}
}
