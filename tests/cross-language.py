import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "packages", "python", "src"))

from asdev_seal import AsdevSeal, hash_secret, verify_secret


def main() -> None:
    payload = json.loads(sys.stdin.read())
    seal = AsdevSeal(key=payload["key"], key_id=payload["keyId"])

    py_unsealed_node = seal.unseal(payload["nodeToken"], context=payload["context"])
    py_token = seal.seal(payload["plaintext"], context=payload["context"])
    py_blind_index = seal.blind_index(payload["plaintext"], context=payload["context"])
    py_verified_node_hash = verify_secret(payload["secret"], payload["nodeSecretHash"])
    py_secret_hash = hash_secret(payload["secret"], iterations=100_000)

    print(
        json.dumps(
            {
                "pyUnsealedNode": py_unsealed_node,
                "pyToken": py_token,
                "pyBlindIndex": py_blind_index,
                "blindIndexMatch": py_blind_index == payload["nodeBlindIndex"],
                "pyVerifiedNodeHash": py_verified_node_hash,
                "pySecretHash": py_secret_hash,
            }
        )
    )


if __name__ == "__main__":
    main()
