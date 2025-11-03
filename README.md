# Instant Withdrawal Test Script (Python)

Python implementation of the instant withdrawal flow for testing.

## Setup

1. **Create virtual environment** (recommended):
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

2. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Configure environment**:
   - Copy `.env.example` to `.env`
   - Fill in all required values

## Usage

Run the script:
```bash
python instant_withdrawal.py
```

## Flow

The script performs the following steps:

1. **Login** - SIWE authentication to get JWT token
2. **Whoami** - Verify authenticated user
3. **Create Subaccount** - Creates a new subaccount via `MultiAccount.addAccount()` and extracts the address from the `AddAccount` event
4. **Approve & Deposit** - Approves collateral token spending and deposits initial collateral via `MultiAccount.depositForAccount()`
5. **Fetch Fee Options** - Lock in available fee options for the withdrawal
6. **Deallocate** - Deallocate funds from the trading account
7. **Transfer to Bridge** - Initiate the bridge transaction on-chain
8. **Fetch Pending Policies** - Get available fee policies for the bridge transaction
9. **Select Fee Policy** - Choose the fastest (lowest cooldown) policy
10. **Confirmation** - Displays the scheduled execution time

## Key Differences from JavaScript Version

- Uses `web3.py` instead of `web3.js` and `ethers.js`
- Uses `eth-account` for account management and signing
- Uses `requests` library for HTTP calls instead of `axios`
- Synchronous execution instead of async (can be made async if needed)
- Python-style naming conventions (snake_case instead of camelCase)

## Requirements

- Python 3.8+
- Access to an Ethereum RPC endpoint
- Valid private key with funds for gas
- ABI files for the contracts

## Notes

- The script will automatically estimate gas and apply a 50% buffer
- All blockchain calls are synchronous and will wait for confirmations
- Error handling will display the full error response when available
