#!/usr/bin/env python3
"""
instant_withdrawal.py

A reference implementation demonstrating the complete instant withdrawal flow
on the Symmio protocol.

Complete Flow:
1. Create a new subaccount via MultiAccount.addAccount()
2. Approve and deposit collateral via depositAndAllocateForAccount()
3. Authenticate with SIWE (Sign-In with Ethereum)
4. Lock fee options for instant withdrawal
5. Deallocate and bridge funds on-chain
6. Fetch pending fee policies
7. Select and submit the fastest fee policy

This script serves as a reference for developers integrating instant withdrawals.
"""

import os
import sys
import json
import time
import base64
from typing import Dict, List, Any, Tuple
from dotenv import load_dotenv
import requests
from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3
from web3.contract import Contract

# Load environment variables
load_dotenv()

# Read environment variables
PRIVATE_KEY = os.getenv("PRIVATE_KEY")
WALLET_ADDRESS = os.getenv("WALLET_ADDRESS")
RPC_URL = os.getenv("RPC_URL")
INSTANT_WITHDRAW_BASE_URL = os.getenv("INSTANT_WITHDRAW_BASE_URL")
DOMAIN = os.getenv("DOMAIN")
ORIGIN = os.getenv("ORIGIN")
CHAIN_ID = os.getenv("CHAIN_ID")
AMOUNT_WEI = os.getenv("AMOUNT_WEI")
SYMMIO_DIAMOND_ADDRESS = os.getenv("SYMMIO_DIAMOND_ADDRESS")
MULTI_ACCOUNT_ADDRESS = os.getenv("MULTI_ACCOUNT_ADDRESS")
MUON_URL = os.getenv("MUON_URL")
BRIDGE_ADDRESS = os.getenv("BRIDGE_ADDRESS")
BRIDGE_AMOUNT_U6 = os.getenv("BRIDGE_AMOUNT_U6")
COLLATERAL_ADDRESS = os.getenv("COLLATERAL_ADDRESS")

# Validate required environment variables
required_vars = [
    "PRIVATE_KEY", "WALLET_ADDRESS", "RPC_URL", "INSTANT_WITHDRAW_BASE_URL",
    "DOMAIN", "ORIGIN", "CHAIN_ID", "AMOUNT_WEI",
    "SYMMIO_DIAMOND_ADDRESS", "MULTI_ACCOUNT_ADDRESS",
    "MUON_URL", "BRIDGE_ADDRESS", "BRIDGE_AMOUNT_U6", "COLLATERAL_ADDRESS"
]

missing_vars = [var for var in required_vars if not os.getenv(var)]
if missing_vars:
    print(f"❌ Missing required .env vars: {', '.join(missing_vars)}")
    sys.exit(1)

# Initialize Web3
w3 = Web3(Web3.HTTPProvider(RPC_URL))
if not w3.is_connected():
    print("❌ Failed to connect to RPC")
    sys.exit(1)

# Load account
account = Account.from_key(PRIVATE_KEY)
account_address = Web3.to_checksum_address(WALLET_ADDRESS)

# Load ABIs
with open("abi/DIAMOND_ABI.json", "r") as f:
    DIAMOND_ABI = json.load(f)

with open("abi/MULTI_ACCOUNT_ABI.json", "r") as f:
    MULTI_ACCOUNT_ABI = json.load(f)

# Initialize contracts
multi_account_contract = w3.eth.contract(
    address=Web3.to_checksum_address(MULTI_ACCOUNT_ADDRESS),
    abi=MULTI_ACCOUNT_ABI
)

symmio_diamond_contract = w3.eth.contract(
    address=Web3.to_checksum_address(SYMMIO_DIAMOND_ADDRESS),
    abi=DIAMOND_ABI
)

# Get specific function ABIs
deallocate_function_abi = next(
    (fn for fn in DIAMOND_ABI if fn.get("type") == "function" and fn.get("name") == "deallocate"),
    None
)
transfer_to_bridge_function_abi = next(
    (fn for fn in DIAMOND_ABI if fn.get("type") == "function" and fn.get("name") == "transferToBridge"),
    None
)

if not deallocate_function_abi or not transfer_to_bridge_function_abi:
    print("❌ Could not find required function ABIs")
    sys.exit(1)


def decode_jwt(token: str) -> None:
    """
    Decode and print JWT payload for debugging.
    
    Args:
        token: JWT token string
    """
    try:
        payload_part = token.split(".")[1]
        # Add padding if needed
        padding = 4 - len(payload_part) % 4
        if padding != 4:
            payload_part += "=" * padding
        decoded = json.loads(base64.b64decode(payload_part).decode("utf-8"))
        print("🔍 JWT payload:", decoded)
    except Exception:
        pass


def login(subaccount_addr: str) -> str:
    """
    Authenticate using SIWE (Sign-In with Ethereum).
    
    The authentication flow follows the SIWE standard:
    1. Request a nonce from the server
    2. Get the sign-in message template
    3. Sign the message with the EOA's private key
    4. Exchange the signed message for a JWT token
    
    Args:
        subaccount_addr: The subaccount address to authenticate with
        
    Returns:
        str: The JWT authorization token
    """
    # Step 1: Get nonce
    nonce_resp = requests.post(
        f"{INSTANT_WITHDRAW_BASE_URL}/v1/auth/nonce",
        json={"address": subaccount_addr}
    )
    nonce_resp.raise_for_status()
    nonce = nonce_resp.json()["nonce"]

    # Step 2: Get sign-in message
    message_resp = requests.get(
        f"{INSTANT_WITHDRAW_BASE_URL}/v1/auth/sign-in-message",
        params={"address": subaccount_addr, "domain": DOMAIN, "uri": ORIGIN}
    )
    message_resp.raise_for_status()
    message_data = message_resp.json()
    raw_message = message_data["message"]
    params = message_data["params"]

    # Step 3: Sign message
    message = encode_defunct(text=raw_message)
    signed_message = account.sign_message(message)
    signature = "0x" + signed_message.signature.hex()

    # Step 4: Login with signature
    payload = {
        "domain": params["domain"],
        "address": params["address"],
        "uri": params["uri"],
        "version": params["version"],
        "chainId": params["chainId"],
        "issuedAt": params["issuedAt"],
        "nonce": params["nonce"],
        "statement": params["statement"],
        "expirationTime": params.get("expiration_time") or params.get("expirationTime"),
    }

    login_resp = requests.post(
        f"{INSTANT_WITHDRAW_BASE_URL}/v1/auth/login",
        json={"message": payload, "signature": signature},
        headers={"Content-Type": "application/json"}
    )
    login_resp.raise_for_status()
    print("→ /v1/auth/login:", login_resp.json())

    token = login_resp.json().get("accessToken")
    if not token:
        raise Exception("Login failed; no accessToken")

    return token


def whoami(token: str) -> str:
    """
    Get current authenticated user address from JWT.
    
    Args:
        token: JWT authorization token
        
    Returns:
        str: The authenticated address
    """
    resp = requests.get(
        f"{INSTANT_WITHDRAW_BASE_URL}/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"}
    )
    resp.raise_for_status()
    me = resp.json()["address"]
    print("✅ /auth/me says:", me)
    return me


def create_subaccount(name: str = "Test Subaccount") -> str:
    """
    Create a new subaccount via MultiAccount.addAccount().
    
    Subaccounts are created through the MultiAccount contract, which acts as
    a proxy to manage multiple trading accounts under one EOA.
    
    Args:
        name: A descriptive name for the subaccount
        
    Returns:
        str: The address of the newly created subaccount
    """
    print(f"▶️  Creating new subaccount: '{name}'")
    
    try:
        # Build transaction to call addAccount
        add_account_tx = multi_account_contract.functions.addAccount(name).build_transaction({
            "from": WALLET_ADDRESS,
            "gas": 8000000,  # Sufficient gas for addAccount
            "gasPrice": w3.eth.gas_price,
            "nonce": w3.eth.get_transaction_count(WALLET_ADDRESS, "pending")
        })
        
        # Sign and send using w3.eth.account.sign_transaction
        signed_txn = w3.eth.account.sign_transaction(add_account_tx, private_key=PRIVATE_KEY)
        tx_hash = w3.eth.send_raw_transaction(signed_txn.raw_transaction)
        print(f"   → Transaction sent: {tx_hash.hex()}")
        
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
        print(f"   → Transaction confirmed: {receipt['transactionHash'].hex()}")
        
        # Parse AddAccount event using contract event processor
        event_signature_hash = w3.keccak(text="AddAccount(address,address,string)").hex()
        
        for log in receipt.logs:
            if log.topics[0].hex() == event_signature_hash:
                # Use contract's event processor
                decoded_event = multi_account_contract.events.AddAccount().process_log(log)
                account_address = decoded_event["args"]["account"]
                user_address = decoded_event["args"]["user"]
                account_name = decoded_event["args"]["name"]
                
                print(f"   ↪️  User: {user_address}")
                print(f"   ↪️  New subaccount: {account_address}")
                print(f"   ↪️  Name: {account_name}")
                
                return Web3.to_checksum_address(account_address)
        
        print("❌ AddAccount event not found in transaction logs.")
        raise Exception("AddAccount event not found in receipt")
        
    except Exception as e:
        print(f"❌ Error adding account: {e}")
        raise


def approve_collateral(amount: int) -> None:
    """
    Approve the MultiAccount contract to spend collateral tokens.
    
    Before depositing collateral, we must approve the MultiAccount contract
    to spend the ERC20 collateral tokens on our behalf.
    
    Args:
        amount: The amount of tokens to approve (in smallest unit, e.g., USDC has 6 decimals)
    """
    print(f"▶️  Approving {amount} collateral tokens for MultiAccount")
    
    # Standard ERC20 ABI for approve function
    erc20_abi = [
        {
            "constant": False,
            "inputs": [
                {"name": "spender", "type": "address"},
                {"name": "amount", "type": "uint256"}
            ],
            "name": "approve",
            "outputs": [{"name": "", "type": "bool"}],
            "type": "function"
        }
    ]
    
    collateral_contract = w3.eth.contract(
        address=Web3.to_checksum_address(COLLATERAL_ADDRESS),
        abi=erc20_abi
    )
    
    approve_tx = collateral_contract.functions.approve(
        Web3.to_checksum_address(MULTI_ACCOUNT_ADDRESS),
        amount
    ).build_transaction({
        "from": WALLET_ADDRESS,
        "gas": 100000,
        "gasPrice": w3.eth.gas_price,
        "nonce": w3.eth.get_transaction_count(WALLET_ADDRESS, "pending")
    })
    
    # Sign and send using w3.eth.account.sign_transaction
    signed_txn = w3.eth.account.sign_transaction(approve_tx, private_key=PRIVATE_KEY)
    tx_hash = w3.eth.send_raw_transaction(signed_txn.raw_transaction)
    print(f"   → Approval tx sent: {tx_hash.hex()}")
    
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    print(f"✅ Approval tx mined: {receipt['transactionHash'].hex()}")


def deposit_for_account(subaccount_addr: str, amount: int) -> None:
    """
    Deposit and allocate collateral for the subaccount.
    
    This function calls depositAndAllocateForAccount(), which performs both
    the deposit and allocation to the Symmio protocol in a single transaction.
    
    Args:
        subaccount_addr: The subaccount address to deposit for
        amount: The amount of collateral to deposit (in smallest unit)
    """
    print(f"▶️  Depositing & allocating {amount} collateral for subaccount {subaccount_addr}")
    
    deposit_tx = multi_account_contract.functions.depositAndAllocateForAccount(
        Web3.to_checksum_address(subaccount_addr),
        amount
    ).build_transaction({
        "from": WALLET_ADDRESS,
        "gas": 500000,
        "gasPrice": w3.eth.gas_price,
        "nonce": w3.eth.get_transaction_count(WALLET_ADDRESS, "pending")
    })
    
    # Sign and send using w3.eth.account.sign_transaction
    signed_txn = w3.eth.account.sign_transaction(deposit_tx, private_key=PRIVATE_KEY)
    tx_hash = w3.eth.send_raw_transaction(signed_txn.raw_transaction)
    print(f"   → Deposit & allocate tx sent: {tx_hash.hex()}")
    
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    print(f"✅ Deposit & allocate tx mined: {receipt['transactionHash'].hex()}")


def fetch_fee_options(token: str, account_addr: str) -> List[Dict]:
    """
    Fetch and lock fee options for instant withdrawal.
    
    This endpoint locks the available fee policies for the account,
    allowing you to see the options before initiating the on-chain transactions.
    
    Args:
        token: JWT authorization token
        account_addr: The subaccount address
        
    Returns:
        list: Available fee options with details like fee amount and cooldown period
    """
    base = INSTANT_WITHDRAW_BASE_URL.rstrip("/")
    resp = requests.post(
        f"{base}/v1/fee-options",
        json={},
        params={
            "account": account_addr,
            "amount": BRIDGE_AMOUNT_U6
        },
        headers={"Authorization": f"Bearer {token}"}
    )
    resp.raise_for_status()
    return resp.json()["options"]


def deallocate_for_account(account_addr: str, amount_units: int) -> str:
    """
    Deallocate funds from the Symmio protocol.
    
    Deallocation moves funds from the allocated (trading) balance back to the
    available balance, making them ready for withdrawal. This requires a
    Muon signature to verify the account's uPnL (unrealized profit/loss).
    
    Args:
        account_addr: The subaccount address
        amount_units: Amount to deallocate (in smallest unit)
        
    Returns:
        str: The transaction hash
    """
    print(f"▶️  Starting deallocation for {account_addr}")

    # Build Muon URL
    muon_base = MUON_URL if MUON_URL.endswith("/") else MUON_URL + "/"
    full_url = (
        f"{muon_base}?app=symmio&method=uPnl_A"
        f"&params%5BpartyA%5D={account_addr}"
        f"&params%5BchainId%5D={CHAIN_ID}"
        f"&params%5Bsymmio%5D={SYMMIO_DIAMOND_ADDRESS}"
    )
    print("   → Muon URL:", full_url)

    # Fetch Muon signature
    resp = requests.get(full_url)
    resp.raise_for_status()
    data = resp.json()

    if not data.get("success"):
        raise Exception(f"Muon sig failure: {data}")

    muon = data["result"]

    # Extract fields
    req_id = muon["reqId"]
    timestamp = muon["data"]["timestamp"]
    upnl = muon["data"]["result"]["uPnl"]
    nonce_address = muon["data"]["init"]["nonceAddress"]
    gateway_signature = muon["nodeSignature"]
    sig_data = muon["signatures"][0]
    signature = sig_data["signature"]
    owner = sig_data["owner"]

    # Format the SingleUpnlSig struct
    upnl_sig_formatted = {
        "reqId": bytes.fromhex(req_id[2:] if req_id.startswith("0x") else req_id),
        "timestamp": int(timestamp),
        "upnl": int(upnl),
        "gatewaySignature": bytes.fromhex(gateway_signature[2:] if gateway_signature.startswith("0x") else gateway_signature),
        "sigs": {
            "signature": int(signature, 16) if isinstance(signature, str) else signature,
            "owner": owner,
            "nonce": nonce_address
        }
    }

    print(f"▶️  Deallocating {amount_units} units…")

    # Build the upnl signature struct for the contract call
    upnl_sig_tuple = (
        upnl_sig_formatted["reqId"],
        upnl_sig_formatted["timestamp"],
        upnl_sig_formatted["upnl"],
        upnl_sig_formatted["gatewaySignature"],
        (
            upnl_sig_formatted["sigs"]["signature"],
            Web3.to_checksum_address(upnl_sig_formatted["sigs"]["owner"]),
            Web3.to_checksum_address(upnl_sig_formatted["sigs"]["nonce"])
        )
    )

    # Use contract to encode the call
    diamond_contract = w3.eth.contract(
        address=Web3.to_checksum_address(SYMMIO_DIAMOND_ADDRESS),
        abi=DIAMOND_ABI
    )
    
    # Encode the deallocate function call
    call_data = diamond_contract.functions.deallocate(
        amount_units, upnl_sig_tuple
    )._encode_transaction_data()

    # Estimate gas
    estimated_gas = multi_account_contract.functions._call(
        Web3.to_checksum_address(account_addr),
        [call_data]
    ).estimate_gas({"from": WALLET_ADDRESS})

    gas_limit = int(estimated_gas * 1.5)
    gas_price = w3.eth.gas_price

    # Send transaction
    tx = multi_account_contract.functions._call(
        Web3.to_checksum_address(account_addr),
        [call_data]
    ).build_transaction({
        "from": WALLET_ADDRESS,
        "gas": gas_limit,
        "gasPrice": gas_price,
        "nonce": w3.eth.get_transaction_count(WALLET_ADDRESS)
    })

    signed_tx = account.sign_transaction(tx)
    # Compatibility: SignedTransaction may expose raw bytes under different attribute names
    raw_signed = getattr(signed_tx, "rawTransaction", None) or getattr(signed_tx, "raw_transaction", None)
    if raw_signed is None:
        # Fallback: some versions may use 'raw' or 'signed_transaction' --- try common alternatives
        raw_signed = getattr(signed_tx, "raw", None) or getattr(signed_tx, "signed_transaction", None)
    if raw_signed is None:
        raise RuntimeError("Could not find raw signed transaction on SignedTransaction object")
    tx_hash = w3.eth.send_raw_transaction(raw_signed)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)

    print(f"✅ Deallocation tx mined: {receipt['transactionHash'].hex()}")
    return receipt["transactionHash"].hex()


def transfer_to_bridge_for_account(account_addr: str, amount_units: int) -> int:
    """
    Transfer funds to the bridge contract.
    
    This initiates the withdrawal by transferring funds from the subaccount
    to the bridge contract. The bridge transaction ID is extracted from the
    TransferToBridge event and used to select a fee policy.
    
    Args:
        account_addr: The subaccount address
        amount_units: Amount to bridge (in smallest unit)
        
    Returns:
        int: The bridge transaction ID
    """
    print(f"▶️  Starting transferToBridge for {account_addr}")

    # Use contract to encode the transferToBridge call
    diamond_contract = w3.eth.contract(
        address=Web3.to_checksum_address(SYMMIO_DIAMOND_ADDRESS),
        abi=DIAMOND_ABI
    )
    
    encoded_transfer_data = diamond_contract.functions.transferToBridge(
        amount_units, Web3.to_checksum_address(BRIDGE_ADDRESS)
    )._encode_transaction_data()

    # Wrap in multi-account proxy call
    wrapped = multi_account_contract.functions._call(
        Web3.to_checksum_address(account_addr),
        [encoded_transfer_data]
    )

    # Log Tenderly simulation details
    tx_data = wrapped._encode_transaction_data()
    print("📝 Tenderly simulation details:")
    print(f"  ↳ To:   {MULTI_ACCOUNT_ADDRESS}")
    print(f"  ↳ Data: {tx_data}")

    # Simulate
    try:
        wrapped.call({"from": WALLET_ADDRESS})
        print("   ↪️  Simulation OK")
    except Exception as err:
        print(f"   ❌ Simulation reverted: {err}")
        raise

    # Estimate gas
    raw_gas = wrapped.estimate_gas({"from": WALLET_ADDRESS})
    gas_limit = int(raw_gas * 1.5)
    gas_price = w3.eth.gas_price
    print(f"   ↪️  Sending tx (gasLimit={gas_limit}, gasPrice={gas_price})")

    # Build and send transaction
    tx = wrapped.build_transaction({
        "from": WALLET_ADDRESS,
        "gas": gas_limit,
        "gasPrice": gas_price,
        "nonce": w3.eth.get_transaction_count(WALLET_ADDRESS)
    })

    signed_tx = account.sign_transaction(tx)
    # Compatibility: SignedTransaction may expose raw bytes under different attribute names
    raw_signed = getattr(signed_tx, "rawTransaction", None) or getattr(signed_tx, "raw_transaction", None)
    if raw_signed is None:
        raw_signed = getattr(signed_tx, "raw", None) or getattr(signed_tx, "signed_transaction", None)
    if raw_signed is None:
        raise RuntimeError("Could not find raw signed transaction on SignedTransaction object")
    tx_hash = w3.eth.send_raw_transaction(raw_signed)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)

    print(f"✅ transferToBridge tx mined: {receipt['transactionHash'].hex()}")

    # Parse the TransferToBridge event
    transfer_to_bridge_event_signature = w3.keccak(text="TransferToBridge(address,uint256,address,uint256)")

    log = None
    for log_entry in receipt["logs"]:
        if log_entry["topics"][0] == transfer_to_bridge_event_signature:
            log = log_entry
            break

    if not log:
        print("❌ TransferToBridge event not found in receipt")
        print("Available logs:", [{"topics": l["topics"], "data": l["data"]} for l in receipt["logs"]])
        raise Exception("TransferToBridge event not found in receipt")

    print(f"🔍 Event log data: {log['data'].hex()}")
    print(f"🔍 Event log topics: {[t.hex() for t in log['topics']]}")

    # Decode all 4 parameters from data field
    decoded = w3.codec.decode(
        ["address", "uint256", "address", "uint256"],
        log["data"]
    )

    user = decoded[0]
    amount = decoded[1]
    bridge_address = decoded[2]
    transaction_id = decoded[3]

    print(f"   ↪️  Decoded user: {user}")
    print(f"   ↪️  Decoded amount: {amount}")
    print(f"   ↪️  Decoded bridgeAddress: {bridge_address}")
    print(f"   ↪️  Decoded transactionId: {transaction_id}")

    bridge_id_number = int(transaction_id)
    print(f"   ↪️  Bridge transactionId (final): {bridge_id_number}")

    return bridge_id_number


def find_highest_bridge_id(token: str, wallet_subaccount: str) -> str:
    """Find the highest bridge ID for the account"""
    base = INSTANT_WITHDRAW_BASE_URL.rstrip("/")
    headers = {"Authorization": f"Bearer {token}"}
    page_size = 20

    resp = requests.post(
        f"{base}/v1/bridges/{wallet_subaccount}/0/{page_size}",
        json={},
        headers=headers
    )
    resp.raise_for_status()

    bridges = resp.json().get("bridges", [])
    if not bridges:
        raise Exception("No bridge transactions found for account")

    # Find highest bridge_id
    highest = max(bridges, key=lambda b: int(b["bridge_id"]))

    print(f"→ Highest bridgeId: {highest['bridge_id']}\n"
          f"    • state: {highest['bridge_state']}\n"
          f"    • type:  {highest['bridge_type']}\n"
          f"    • amount: {highest['bridge_amount']}")

    return highest["bridge_id"]


def fetch_pending_fee_policies(token: str, wallet_subaccount: str) -> List[Dict]:
    """
    Fetch available instant withdrawal fee policy options.
    
    After bridging funds, there are multiple fee policies available with
    different processing times and fees. This endpoint returns all options
    that were locked during the fee options call.
    
    Args:
        token: JWT authorization token
        wallet_subaccount: The subaccount address
        
    Returns:
        list: Available fee policy options with details like fee amount and cooldown
    """
    base = INSTANT_WITHDRAW_BASE_URL.rstrip("/")
    headers = {"Authorization": f"Bearer {token}"}

    resp = requests.get(
        f"{base}/v1/pending-fee-policy/{wallet_subaccount}",
        headers=headers
    )
    resp.raise_for_status()

    data = resp.json()
    policies = data.get("policies") or data.get("options")

    if not policies:
        raise Exception("No pending fee policies found for account")

    print("→ Retrieved pending fee policies:", policies)
    return policies


def wait_for_bridge_in_api(token: str, wallet_subaccount: str, expected_id: int, timeout: int = 30000) -> str:
    """Wait for bridge to appear in API"""
    start = time.time()
    while (time.time() - start) * 1000 < timeout:
        latest_id = find_highest_bridge_id(token, wallet_subaccount)
        if int(latest_id) >= expected_id:
            return latest_id
        print(f"   ↻ waiting for API to index bridge {expected_id}…")
        time.sleep(2)

    raise Exception(f"Timed out waiting for API to index bridge {expected_id}")


def select_fee_policy(token: str, bridge_id: int, policy: Dict) -> Dict:
    """
    Select a specific fee policy to complete the instant withdrawal.
    
    After reviewing the available options, select the desired fee policy
    to finalize the withdrawal. This typically selects the fastest option.
    
    Args:
        token: JWT authorization token
        bridge_id: The bridge transaction ID from the on-chain transfer
        policy: The fee policy object to select
        
    Returns:
        dict: The submission result including execution time
    """
    base = INSTANT_WITHDRAW_BASE_URL.rstrip("/")

    resp = requests.post(
        f"{base}/v1/select-fee-policy",
        json={
            "symmioBridgeId": int(bridge_id),
            "cooldown": int(policy["cooldown"]),
            "feeAmount": int(policy["fee"])
        },
        headers={"Authorization": f"Bearer {token}"}
    )
    resp.raise_for_status()

    print("→ select-fee-policy response:", resp.json())
    return resp.json()


def main():
    """
    Execute the complete instant withdrawal flow.
    
    This demonstrates the full sequence of operations required for an instant
    withdrawal from the Symmio protocol:
    
    1. Create a new subaccount
    2. Approve collateral spending
    3. Deposit and allocate collateral
    4. Authenticate with SIWE
    5. Lock fee options
    6. Deallocate funds from trading balance
    7. Transfer funds to bridge contract
    8. Fetch pending fee policies
    9. Select and submit the fastest fee policy
    """
    try:
        print(f"ENV wallet account: {account_address}")

        print("1) Creating new subaccount…")
        wallet_subaccount = create_subaccount(name="Instant Withdrawal Test")
        
        print("\n2) Approving & depositing collateral…")
        deposit_amount = int(BRIDGE_AMOUNT_U6)
        approve_collateral(deposit_amount)
        deposit_for_account(wallet_subaccount, deposit_amount)

        print("\n3) Logging in with subaccount…")
        token = login(account_address)
        decode_jwt(token)

        print("4) Whoami…")
        me = whoami(token)

        print("\n5) Locking fee options…")
        options = fetch_fee_options(token, wallet_subaccount)
        print("\nFee Options:")
        for opt in options:
            valid_time = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(opt["validTime"]))
            print(f"  • fee: {opt['fee']}, cooldown: {opt['cooldown']}s, validUntil: {valid_time}")

        print("\n6) Deallocate & bridge ON-CHAIN…")
        deallocate_for_account(wallet_subaccount, int(AMOUNT_WEI))
        chain_bridge_id = transfer_to_bridge_for_account(wallet_subaccount, int(BRIDGE_AMOUNT_U6))

        print("7) Fetching pending fee policies…")
        policies = fetch_pending_fee_policies(token, wallet_subaccount)

        # Pick the fastest policy (smallest cooldown)
        fastest = min(policies, key=lambda p: p["cooldown"])
        print("→ Fastest policy:", fastest)

        print("8) Submitting fee policy…")
        result = select_fee_policy(token, chain_bridge_id, fastest)

        execution_time = time.strftime(
            "%Y-%m-%d %H:%M:%S",
            time.localtime(result["execution_time"])
        )
        print(f"✅ Withdrawal scheduled for: {execution_time}")

    except Exception as err:
        if hasattr(err, "response"):
            print(f"❌ Flow error: {err.response.json() if hasattr(err.response, 'json') else err}")
        else:
            print(f"❌ Flow error: {err}")
        sys.exit(1)


if __name__ == "__main__":
    main()
