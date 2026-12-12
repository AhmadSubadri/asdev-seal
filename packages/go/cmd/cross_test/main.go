package main

import (
	"encoding/json"
	"io"
	"os"

	seal "github.com/AhmadSubadri/asdev-seal/packages/go"
)

type input struct {
	Key            string `json:"key"`
	KeyID          string `json:"keyId"`
	Plaintext      string `json:"plaintext"`
	Context        string `json:"context"`
	NodeToken      string `json:"nodeToken"`
	NodeBlindIndex string `json:"nodeBlindIndex"`
	NodeSecretHash string `json:"nodeSecretHash"`
	Secret         string `json:"secret"`
}

type output struct {
	GoUnsealedNode     string `json:"goUnsealedNode"`
	GoToken            string `json:"goToken"`
	GoBlindIndex       string `json:"goBlindIndex"`
	BlindIndexMatch    bool   `json:"blindIndexMatch"`
	GoVerifiedNodeHash bool   `json:"goVerifiedNodeHash"`
	GoSecretHash       string `json:"goSecretHash"`
}

func main() {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		panic(err)
	}
	var in input
	if err := json.Unmarshal(raw, &in); err != nil {
		panic(err)
	}

	s, err := seal.New(seal.Config{Key: in.Key, KeyID: in.KeyID})
	if err != nil {
		panic(err)
	}

	unsealed, err := s.Unseal(in.NodeToken, seal.UnsealOptions{Context: in.Context})
	if err != nil {
		panic(err)
	}

	goToken, err := s.Seal(in.Plaintext, seal.SealOptions{Context: in.Context})
	if err != nil {
		panic(err)
	}

	goIdx := s.BlindIndex(in.Plaintext, seal.BlindIndexOptions{Context: in.Context})
	goHash, err := seal.HashSecret(in.Secret, 100_000)
	if err != nil {
		panic(err)
	}

	out := output{
		GoUnsealedNode:     unsealed,
		GoToken:            goToken,
		GoBlindIndex:       goIdx,
		BlindIndexMatch:    goIdx == in.NodeBlindIndex,
		GoVerifiedNodeHash: seal.VerifySecret(in.Secret, in.NodeSecretHash),
		GoSecretHash:       goHash,
	}

	enc, err := json.Marshal(out)
	if err != nil {
		panic(err)
	}
	os.Stdout.Write(enc)
}
