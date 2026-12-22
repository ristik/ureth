// Run from the matching bft-core checkout with the private generation stopped:
// go run /path/to/governed_root_pairs.go PRIVATE_ROOT_DB NETWORK_ID < readbacks.jsonl > pairs.json
// Only the immutable public quality history is exported. There is no signing or key input.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-go-base/types"
)

func run() error {
	if len(os.Args) != 3 {
		return fmt.Errorf("usage: governed_root_pairs PRIVATE_ROOT_DB NETWORK_ID < readbacks.jsonl")
	}
	network, err := strconv.ParseUint(os.Args[2], 10, 16)
	if err != nil {
		return err
	}
	db, err := storage.OpenBoltStorageReadOnly(os.Args[1])
	if err != nil {
		return err
	}
	defer db.Close()
	pairs := map[string]string{}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 64*1024*1024)
	for scanner.Scan() {
		var block struct {
			Companion struct {
				Witnesses []string `json:"witnesses"`
			} `json:"companion"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &block); err != nil {
			return err
		}
		if len(block.Companion.Witnesses) != 2 {
			return fmt.Errorf("missing canonical UC/TR witnesses")
		}
		tr, err := hex.DecodeString(strings.TrimPrefix(block.Companion.Witnesses[1], "0x"))
		if err != nil || len(tr) == 0 {
			return fmt.Errorf("invalid TR witness")
		}
		hash := sha256.Sum256(tr)
		key := hex.EncodeToString(hash[:])
		if _, present := pairs[key]; present {
			continue
		}
		pair, err := db.QualityPair(types.NetworkID(network), types.PartitionID(8), types.ShardID{}, hash)
		if err != nil {
			return fmt.Errorf("quality pair %s: %w", key, err)
		}
		pairs[key] = "0x" + hex.EncodeToString(pair)
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(pairs)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
