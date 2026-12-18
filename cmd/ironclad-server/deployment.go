package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	btcec "github.com/btcsuite/btcd/btcec/v2"
	"github.com/gnolang/gno/gno.land/pkg/gnoclient"
	"github.com/gnolang/gno/gno.land/pkg/sdk/vm"
	"github.com/gnolang/gno/tm2/pkg/amino"
	abci "github.com/gnolang/gno/tm2/pkg/bft/abci/types"
	rpcclient "github.com/gnolang/gno/tm2/pkg/bft/rpc/client"
	"github.com/gnolang/gno/tm2/pkg/crypto"
	"github.com/gnolang/gno/tm2/pkg/crypto/secp256k1"
	"github.com/gnolang/gno/tm2/pkg/std"
)

const (
	deploymentCreatorAddress = "g19a2ngt2d6stgcrpcwc99k5kdnlrt63aa4luv6s"
	deploymentPackagePath    = "gno.land/p/g19a2ngt2d6stgcrpcwc99k5kdnlrt63aa4luv6s/ironclad"
	deploymentChainID        = "gnoland-1"
)

type deploymentSignedRequest struct {
	ChainID   string              `json:"chainId"`
	Address   string              `json:"address"`
	Document  deploymentDocument  `json:"document"`
	Signature deploymentSignature `json:"signature"`
}

type deploymentDocument struct {
	Msgs          []deploymentMessage `json:"msgs"`
	Fee           deploymentFee       `json:"fee"`
	ChainID       string              `json:"chain_id"`
	Memo          string              `json:"memo"`
	AccountNumber json.RawMessage     `json:"account_number"`
	Sequence      json.RawMessage     `json:"sequence"`
}

type deploymentMessage struct {
	Type  string          `json:"type"`
	Value json.RawMessage `json:"value"`
}

type deploymentFee struct {
	Amount []deploymentCoin `json:"amount"`
	Gas    string           `json:"gas"`
}

type deploymentCoin struct {
	Amount string `json:"amount"`
	Denom  string `json:"denom"`
}

type deploymentSignature struct {
	PubKey struct {
		TypeURL string `json:"typeUrl"`
		Value   string `json:"value"`
	} `json:"pubKey"`
	Signature string `json:"signature"`
}

type deploymentAddPackageValue struct {
	Creator    string          `json:"creator"`
	Send       json.RawMessage `json:"send"`
	Deposit    json.RawMessage `json:"deposit"`
	MaxDeposit json.RawMessage `json:"max_deposit"`
	Package    struct {
		Name  string `json:"name"`
		Path  string `json:"path"`
		Files []struct {
			Name string `json:"name"`
			Body string `json:"body"`
		} `json:"files"`
	} `json:"package"`
}

type deploymentSourceFile struct {
	Name string `json:"Name"`
	Body string `json:"Body"`
}

func newDeploymentPackageHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		if host != "127.0.0.1:8502" && host != "localhost:8502" {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "deployment interface is local-only"})
			return
		}
		pkg, digest, err := readDeploymentPackage()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"Name":         "ironclad",
			"Path":         deploymentPackagePath,
			"Files":        pkg,
			"sourceDigest": digest,
		})
	})
}

func readDeploymentPackage() ([]deploymentSourceFile, string, error) {
	dir := filepath.Join("gno", "p", deploymentCreatorAddress, "ironclad")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, "", fmt.Errorf("pure package source unavailable: %w", err)
	}
	files := make([]deploymentSourceFile, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if filepath.Ext(name) != ".gno" && name != "gnomod.toml" {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, "", fmt.Errorf("unable to read package file %s: %w", name, err)
		}
		files = append(files, deploymentSourceFile{Name: name, Body: string(body)})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	if len(files) == 0 {
		return nil, "", fmt.Errorf("pure package is empty")
	}

	h := sha256.New()
	for _, file := range files {
		fmt.Fprintf(h, "%d:%s|%d:%s", len(file.Name), file.Name, len(file.Body), file.Body)
	}
	return files, hex.EncodeToString(h.Sum(nil)), nil
}

func newDeploymentSimulationHandler(defaultRPC string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		if host != "127.0.0.1:8502" && host != "localhost:8502" {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "deployment interface is local-only"})
			return
		}
		var req deploymentSignedRequest
		if status := decodeJSONBody(w, r, maxJSONResponseBytes, &req); status != 0 {
			writeJSON(w, status, map[string]any{"error": requestDecodeError(status)})
			return
		}

		tx, accountNumber, sequence, pubKey, sourceDigest, err := reconstructDeploymentTransaction(req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}

		if defaultRPC == "" {
			defaultRPC = "https://rpc.gno.land:443"
		}
		rpc, err := rpcclient.NewHTTPClient(defaultRPC)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "unable to initialize mainnet RPC client"})
			return
		}
		client := &gnoclient.Client{RPCClient: rpc}
		deliver, err := client.SimulateResult(&tx)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"error":  "Gno v1.9.0 simulation failed",
				"detail": err.Error(),
			})
			return
		}
		if err := validateDeploymentSimulation(deliver, tx.Fee.GasWanted); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"error":        "simulation failed",
				"detail":       err.Error(),
				"gasWanted":    tx.Fee.GasWanted,
				"gasUsed":      deliver.GasUsed,
				"sourceDigest": sourceDigest,
			})
			return
		}

		encoded, err := amino.Marshal(&tx)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "unable to encode reviewed transaction"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"chainId":              deploymentChainID,
			"creator":              deploymentCreatorAddress,
			"packagePath":          deploymentPackagePath,
			"accountNumber":        accountNumber,
			"sequence":             sequence,
			"pubKeyAddress":        pubKey.Address().String(),
			"gasWanted":            tx.Fee.GasWanted,
			"gasFee":               tx.Fee.GasFee.String(),
			"gasUsed":              deliver.GasUsed,
			"sourceDigest":         sourceDigest,
			"memo":                 tx.Memo,
			"encodedTxBase64":      base64.StdEncoding.EncodeToString(encoded),
			"readyForManualReview": true,
			"broadcastEnabled":     false,
			"result": map[string]any{
				"log":  deliver.Log,
				"info": deliver.Info,
			},
		})
	})
}

func validateDeploymentSimulation(deliver *abci.ResponseDeliverTx, gasWanted int64) error {
	if deliver == nil {
		return fmt.Errorf("simulation returned no result")
	}
	if deliver.Error != nil {
		detail := deliver.Error.Error()
		if deliver.Log != "" {
			detail += ": " + deliver.Log
		}
		return fmt.Errorf("%s", detail)
	}
	if deliver.GasUsed > gasWanted {
		return fmt.Errorf("gas used %d exceeds Adena-signed gas wanted %d", deliver.GasUsed, gasWanted)
	}
	return nil
}

func reconstructDeploymentTransaction(req deploymentSignedRequest) (std.Tx, uint64, uint64, crypto.PubKey, string, error) {
	if req.ChainID != deploymentChainID || req.Document.ChainID != deploymentChainID {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("signed transaction chain_id must be %s", deploymentChainID)
	}
	if req.Address != deploymentCreatorAddress {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("Adena address does not match the GnoSentinel creator")
	}
	accountNumber, err := parseUnsignedDecimal(req.Document.AccountNumber)
	if err != nil {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("invalid account_number: %w", err)
	}
	sequence, err := parseUnsignedDecimal(req.Document.Sequence)
	if err != nil {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("invalid sequence: %w", err)
	}
	gasWanted, err := strconv.ParseInt(req.Document.Fee.Gas, 10, 64)
	if err != nil || gasWanted <= 0 {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("invalid Adena gas wanted")
	}
	gasFee, err := parseDeploymentGasFee(req.Document.Fee.Amount)
	if err != nil {
		return std.Tx{}, 0, 0, nil, "", err
	}
	if len(req.Document.Msgs) != 1 {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("deployment transaction must contain exactly one message")
	}
	msgDocument := req.Document.Msgs[0]
	if msgDocument.Type != "/vm.m_addpkg" {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("signed message must be /vm.m_addpkg")
	}
	var addValue deploymentAddPackageValue
	if err := json.Unmarshal(msgDocument.Value, &addValue); err != nil {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("invalid /vm.m_addpkg value")
	}
	if addValue.Creator != deploymentCreatorAddress {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("AddPackage creator must be %s", deploymentCreatorAddress)
	}
	creator, err := crypto.AddressFromBech32(addValue.Creator)
	if err != nil {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("invalid AddPackage creator")
	}
	if addValue.Package.Name != "ironclad" || addValue.Package.Path != deploymentPackagePath {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("signed package path must be %s", deploymentPackagePath)
	}

	send, err := parseDeploymentCoinsRaw(addValue.Send)
	if err != nil {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("invalid send coins")
	}
	if !send.IsZero() {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("deployment send envelope must be empty")
	}
	maxDeposit, err := parseDeploymentMaxDeposit(addValue.Deposit, addValue.MaxDeposit)
	if err != nil {
		return std.Tx{}, 0, 0, nil, "", err
	}

	localFiles, sourceDigest, err := readDeploymentPackage()
	if err != nil {
		return std.Tx{}, 0, 0, nil, "", err
	}
	localByName := make(map[string]string, len(localFiles))
	for _, file := range localFiles {
		localByName[file.Name] = file.Body
	}
	if len(addValue.Package.Files) != len(localFiles) {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("signed package file set does not match the local package")
	}
	memFiles := make([]*std.MemFile, 0, len(addValue.Package.Files))
	signedNames := make(map[string]bool, len(addValue.Package.Files))
	for _, signedFile := range addValue.Package.Files {
		localBody, ok := localByName[signedFile.Name]
		if !ok || localBody != signedFile.Body {
			return std.Tx{}, 0, 0, nil, "", fmt.Errorf("signed package source does not match local file %s", signedFile.Name)
		}
		if signedNames[signedFile.Name] {
			return std.Tx{}, 0, 0, nil, "", fmt.Errorf("duplicate signed package file %s", signedFile.Name)
		}
		signedNames[signedFile.Name] = true
		memFiles = append(memFiles, &std.MemFile{Name: signedFile.Name, Body: signedFile.Body})
	}

	msg := vm.MsgAddPackage{
		Creator:    creator,
		Package:    &std.MemPackage{Name: "ironclad", Path: deploymentPackagePath, Files: memFiles},
		Send:       send,
		MaxDeposit: maxDeposit,
	}
	fee := std.NewFee(gasWanted, gasFee)
	pubKey, signatureBytes, err := parseDeploymentSignature(req.Signature)
	if err != nil {
		return std.Tx{}, 0, 0, nil, "", err
	}
	if pubKey.Address().String() != deploymentCreatorAddress {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("signature public key does not belong to the GnoSentinel creator")
	}
	tx := std.Tx{
		Msgs: []std.Msg{msg},
		Fee:  fee,
		Signatures: []std.Signature{{
			PubKey:    pubKey,
			Signature: signatureBytes,
		}},
		Memo: req.Document.Memo,
	}
	if err := tx.ValidateBasic(); err != nil {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("invalid signed transaction: %w", err)
	}
	signDoc := tx.SignDoc(deploymentChainID, accountNumber, sequence)
	rendering, err := std.VerifySignaturePayload(pubKey, signDoc, signatureBytes)
	if err != nil {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("unable to verify signed transaction: %w", err)
	}
	if rendering == std.PayloadRenderingNone {
		return std.Tx{}, 0, 0, nil, "", fmt.Errorf("Adena signature verification failed")
	}
	return tx, accountNumber, sequence, pubKey, sourceDigest, nil
}

func parseUnsignedDecimal(raw json.RawMessage) (uint64, error) {
	if len(raw) == 0 {
		return 0, fmt.Errorf("missing value")
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return strconv.ParseUint(text, 10, 64)
	}
	var number uint64
	if err := json.Unmarshal(raw, &number); err == nil {
		return number, nil
	}
	return 0, fmt.Errorf("value must be an unsigned decimal string or number")
}

func parseDeploymentCoinsRaw(raw json.RawMessage) (std.Coins, error) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		if text == "" {
			return nil, nil
		}
		return std.ParseCoins(text)
	}
	var coins []deploymentCoin
	if err := json.Unmarshal(raw, &coins); err == nil {
		if len(coins) == 0 {
			return nil, nil
		}
		parts := make([]string, 0, len(coins))
		for _, coin := range coins {
			parts = append(parts, coin.Amount+coin.Denom)
		}
		return std.ParseCoins(strings.Join(parts, ","))
	}
	return nil, fmt.Errorf("coins must be a string or an array")
}

func parseDeploymentMaxDeposit(deposit, maxDeposit json.RawMessage) (std.Coins, error) {
	raw := maxDeposit
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		raw = deposit
	}
	coins, err := parseDeploymentCoinsRaw(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid max_deposit")
	}
	return coins, nil
}

func parseDeploymentGasFee(amount []deploymentCoin) (std.Coin, error) {
	if len(amount) == 0 {
		return std.Coin{}, nil
	}
	if len(amount) != 1 {
		return std.Coin{}, fmt.Errorf("Adena fee must contain exactly one denom")
	}
	amountValue, err := strconv.ParseInt(amount[0].Amount, 10, 64)
	if err != nil || amountValue < 0 {
		return std.Coin{}, fmt.Errorf("invalid Adena gas fee amount")
	}
	if amountValue == 0 {
		return std.Coin{}, nil
	}
	if amount[0].Denom != "ugnot" {
		return std.Coin{}, fmt.Errorf("Adena gas fee must use ugnot")
	}
	return std.Coin{Denom: "ugnot", Amount: amountValue}, nil
}

func parseDeploymentSignature(sig deploymentSignature) (crypto.PubKey, []byte, error) {
	if sig.PubKey.TypeURL != "/tm.PubKeySecp256k1" {
		return nil, nil, fmt.Errorf("Adena public key must be /tm.PubKeySecp256k1")
	}
	pubBytes, err := base64.StdEncoding.DecodeString(sig.PubKey.Value)
	if err != nil {
		return nil, nil, fmt.Errorf("Adena public key value is not standard Base64: %w", err)
	}
	pub, err := decodeAdenaSecp256k1PublicKey(pubBytes)
	if err != nil {
		return nil, nil, err
	}
	signatureBytes, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil || len(signatureBytes) == 0 {
		return nil, nil, fmt.Errorf("invalid Adena signature")
	}
	return pub, signatureBytes, nil
}

func decodeAdenaSecp256k1PublicKey(encoded []byte) (secp256k1.PubKeySecp256k1, error) {
	if len(encoded) == 35 {
		if encoded[0] != 0x0a || encoded[1] != secp256k1.PubKeySecp256k1Size {
			return secp256k1.PubKeySecp256k1{}, fmt.Errorf("invalid Adena protobuf secp256k1 public-key wrapper")
		}
		encoded = encoded[2:]
	}

	switch {
	case len(encoded) == secp256k1.PubKeySecp256k1Size && (encoded[0] == 0x02 || encoded[0] == 0x03):
	case len(encoded) == 65 && encoded[0] == 0x04:
	default:
		return secp256k1.PubKeySecp256k1{}, fmt.Errorf(
			"invalid Adena secp256k1 public key: expected a 33-byte compressed or 65-byte uncompressed SEC1 point, optionally wrapped as protobuf field 1, got %d bytes",
			len(encoded),
		)
	}

	parsed, err := btcec.ParsePubKey(encoded)
	if err != nil {
		return secp256k1.PubKeySecp256k1{}, fmt.Errorf("invalid Adena secp256k1 public-key point: %w", err)
	}
	compressed := parsed.SerializeCompressed()
	var pub secp256k1.PubKeySecp256k1
	copy(pub[:], compressed)
	return pub, nil
}
