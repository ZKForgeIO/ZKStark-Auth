# zkSTARK Authentication System

A production-ready zero-knowledge authentication system using zkSTARK proofs.

## Overview

This authentication system allows users to prove their identity without revealing their secret key. It uses zkSTARK (Zero-Knowledge Scalable Transparent Argument of Knowledge) proofs to provide:

- **Zero-Knowledge**: Proves knowledge of a secret without revealing it
- **Quantum-Resistant**: Based on hash functions, not vulnerable to Shor's algorithm
- **No Trusted Setup**: Completely transparent, no secret parameters
- **Scalable**: Logarithmic verification time
- **Transparent**: All randomness is public, fully auditable

## Architecture

### Components

1. **AuthCircuit** - Defines the computational statement to prove
2. **AuthProver** - Generates zkSTARK proofs (client-side)
3. **AuthVerifier** - Verifies proofs efficiently (server-side)

### Authentication Flow

```
┌─────────────────────────────────────────────────────────────┐
│                    REGISTRATION                              │
├─────────────────────────────────────────────────────────────┤
│ 1. Client generates keypair                                 │
│ 2. Client derives public key from secret                    │
│ 3. Client registers public key with server                  │
│ 4. Server stores: (user_id, public_key, username)           │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│                       LOGIN                                  │
├─────────────────────────────────────────────────────────────┤
│ 1. Server generates fresh challenge                         │
│ 2. Client creates zkSTARK proof:                            │
│    - Statement: "I know secret for this public key"         │
│    - Witness: Private key (never revealed)                  │
│    - Public inputs: Public key, challenge, timestamp        │
│ 3. Server verifies proof (10-50ms)                          │
│ 4. Server issues session token                              │
└─────────────────────────────────────────────────────────────┘
```

## Usage

### Basic Example

```typescript
import { ZKStarkAuth } from './zkstark/src/auth';

// Client-side: Generate proof
const secretKey = '0x1234...'; // User's secret key
const challenge = 'abc123';    // Server-provided challenge

const proof = await ZKStarkAuth.generateAuthProof(secretKey, challenge);
// Takes ~1-3 seconds
// Proof size: ~10-50 KB

// Send proof to server...

// Server-side: Verify proof
const publicKey = proof.publicKey;
const isValid = await ZKStarkAuth.verifyAuthProof(proof, publicKey, challenge);
// Takes ~10-50ms

if (isValid) {
  // Grant access
  console.log('Authentication successful!');
}
```

### Advanced Example

```typescript
import {
  AuthCircuitBuilder,
  AuthProver,
  AuthVerifier,
  AuthProof
} from './zkstark/src/auth';

// === CLIENT SIDE ===

// 1. Derive public key
const publicKey = ZKStarkAuth.derivePublicKey(secretKey);

// 2. Generate signature hash
const signatureHash = AuthCircuitBuilder.generateSignatureHash(
  secretKey,
  challenge
);

// 3. Build statement (public inputs)
const statement = AuthCircuitBuilder.buildStatement(
  publicKey,
  challenge,
  signatureHash
);

// 4. Build witness (private inputs - never revealed)
const witness = AuthCircuitBuilder.buildWitness(secretKey);

// 5. Generate proof with custom parameters
const prover = new AuthProver(
  statement,
  witness,
  128,  // Security parameter (bits)
  8     // Blowup factor
);

const proof: AuthProof = await prover.generateProof();

console.log(`Proof generated in ${proof.timestamp}ms`);
console.log(`Proof size: ${JSON.stringify(proof).length} bytes`);

// === SERVER SIDE ===

// 1. Reconstruct statement from public inputs
const verifierStatement = AuthCircuitBuilder.buildStatement(
  proof.publicKey,
  challenge,
  signatureHash
);

// 2. Create verifier
const verifier = new AuthVerifier(verifierStatement, 128);

// 3. Verify proof with detailed result
const result = await verifier.verify(proof);

console.log('Verification result:', result);
console.log('Valid:', result.isValid);
console.log('Time:', result.verificationTime, 'ms');
console.log('Checks:', result.checksPerformed);

if (result.isValid) {
  // All checks passed
  console.log('✅ Authentication successful');
} else {
  // Failed verification
  console.log('❌ Authentication failed:', result.error);
}

// Get complexity information
const complexity = verifier.getVerificationComplexity(proof);
console.log('Time complexity:', complexity.timeComplexity);
console.log('Space complexity:', complexity.spaceComplexity);

// Estimate gas cost for on-chain verification
const cost = verifier.estimateVerificationCost(proof);
console.log('Hash operations:', cost.hashOperations);
console.log('Field operations:', cost.fieldOperations);
console.log('Estimated gas:', cost.estimatedGasCost);
```

## Integration Guide

### Frontend Integration (React)

```typescript
// src/lib/zkStarkAuthClient.ts
import { ZKStarkAuth } from '@/zkstark/src/auth';

export class ZKStarkAuthClient {
  static async login(secretKey: string): Promise<string> {
    // 1. Request challenge from server
    const response = await fetch('/api/auth/challenge', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        publicKey: ZKStarkAuth.derivePublicKey(secretKey)
      })
    });

    const { challenge } = await response.json();

    // 2. Generate zkSTARK proof (takes 1-3 seconds)
    const proof = await ZKStarkAuth.generateAuthProof(secretKey, challenge);

    // 3. Submit proof to server
    const loginResponse = await fetch('/api/auth/zklogin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ proof })
    });

    const { token } = await loginResponse.json();
    return token;
  }

  static async register(secretKey: string, username: string): Promise<void> {
    const publicKey = ZKStarkAuth.derivePublicKey(secretKey);

    await fetch('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ publicKey, username })
    });
  }
}
```

### Backend Integration (Express)

```typescript
// server/src/controllers/zkAuthController.ts
import { ZKStarkAuth } from '../zkstark/src/auth';
import { supabase } from '../config/supabase';

// Store challenges temporarily (Redis recommended)
const challenges = new Map<string, { challenge: string, expires: number }>();

export async function requestChallenge(req, res) {
  const { publicKey } = req.body;

  // Generate random challenge
  const challenge = crypto.randomBytes(32).toString('hex');

  // Store challenge for 5 minutes
  challenges.set(publicKey, {
    challenge,
    expires: Date.now() + 5 * 60 * 1000
  });

  res.json({ challenge });
}

export async function zkLogin(req, res) {
  const { proof } = req.body;

  // Get stored challenge
  const stored = challenges.get(proof.publicKey);
  if (!stored) {
    return res.status(401).json({ error: 'No challenge found' });
  }

  if (Date.now() > stored.expires) {
    challenges.delete(proof.publicKey);
    return res.status(401).json({ error: 'Challenge expired' });
  }

  // Verify zkSTARK proof
  const isValid = await ZKStarkAuth.verifyAuthProof(
    proof,
    proof.publicKey,
    stored.challenge
  );

  challenges.delete(proof.publicKey);

  if (!isValid) {
    return res.status(401).json({ error: 'Invalid proof' });
  }

  // Get user from database
  const { data: user } = await supabase
    .from('profiles')
    .select('*')
    .eq('public_key', proof.publicKey)
    .maybeSingle();

  if (!user) {
    return res.status(401).json({ error: 'User not found' });
  }

  // Generate session token
  const token = generateSessionToken(user.id);

  res.json({ success: true, token, userId: user.id });
}

export async function register(req, res) {
  const { publicKey, username } = req.body;

  // Check if public key already exists
  const { data: existing } = await supabase
    .from('profiles')
    .select('id')
    .eq('public_key', publicKey)
    .maybeSingle();

  if (existing) {
    return res.status(400).json({ error: 'Public key already registered' });
  }

  // Create user
  const { data: user, error } = await supabase
    .from('profiles')
    .insert({
      public_key: publicKey,
      username,
      created_at: new Date().toISOString()
    })
    .select()
    .single();

  if (error) {
    return res.status(500).json({ error: 'Registration failed' });
  }

  res.json({ success: true, userId: user.id });
}
```

## Performance

### Proof Generation (Client)
- **Time**: 1-3 seconds
- **Size**: 10-50 KB
- **Complexity**: O(n log n) where n is trace length

### Proof Verification (Server)
- **Time**: 10-50 milliseconds
- **Complexity**: O(log n)
- **Memory**: O(log n)

### Security Parameters

| Parameter | Value | Description |
|-----------|-------|-------------|
| Security Level | 128 bits | Collision resistance |
| Soundness Error | 2^-128 | Probability of false proof |
| Field Prime | 2^251 + 17 * 2^192 + 1 | STARK-friendly prime |
| Blowup Factor | 8 | Domain expansion for soundness |
| Query Complexity | ~40 queries | Number of evaluation checks |

## Database Schema

Add these columns to your `profiles` table:

```sql
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS public_key TEXT UNIQUE;
CREATE INDEX IF NOT EXISTS idx_profiles_public_key ON profiles(public_key);
```

## Security Considerations

### ✅ What This Provides

1. **Zero-Knowledge**: Secret key never leaves the client
2. **Replay Protection**: Timestamp and challenge prevent replay attacks
3. **Quantum Resistance**: Based on collision-resistant hash functions
4. **Transparency**: No trusted setup, all randomness is public
5. **Post-Quantum**: Resistant to Shor's algorithm

### ⚠️ Important Notes

1. **Client Security**: Secret key must be stored securely (encrypted storage)
2. **Transport Security**: Always use HTTPS
3. **Challenge Freshness**: Challenges should be single-use and expire quickly
4. **Rate Limiting**: Implement rate limiting on proof verification
5. **Proof Size**: Large proofs (~25KB) - consider caching strategies

### 🔒 Best Practices

1. Store secret keys encrypted on client
2. Use fresh challenges for each login
3. Set challenge expiration (5 minutes recommended)
4. Implement proof caching to reduce regeneration
5. Add proof-of-work for spam prevention
6. Monitor verification times for DoS attacks
7. Log failed verification attempts

## Troubleshooting

### Proof Generation Fails

- **Issue**: Secret key format invalid
- **Solution**: Ensure secret key is hex string starting with '0x'

### Verification Fails

- **Issue**: Timestamp expired
- **Solution**: Generate fresh proof, check system clocks

### Slow Performance

- **Issue**: Proof generation takes too long
- **Solution**: Use Web Workers, reduce security parameter

### Large Proof Size

- **Issue**: Network transfer slow
- **Solution**: Compress proof with gzip, implement caching

## Advanced Features

### Custom Security Parameters

```typescript
const prover = new AuthProver(
  statement,
  witness,
  256,  // Higher security (slower)
  16    // Larger blowup (larger proof)
);
```

### Proof of Work (Anti-Spam)

```typescript
// Proof includes PoW nonce
const proof = await prover.generateProof();
console.log('PoW difficulty:', proof.difficulty);
console.log('PoW nonce:', proof.nonce);

// Verifier automatically checks PoW
const result = await verifier.verify(proof);
```

### Batch Verification

```typescript
// Verify multiple proofs efficiently
const proofs = [proof1, proof2, proof3];
const results = await Promise.all(
  proofs.map(p => verifier.verify(p))
);
```

## Comparison with Other Methods

| Feature | zkSTARK | Ed25519 | zk-SNARK |
|---------|---------|---------|----------|
| Proof Size | 10-50 KB | 64 bytes | ~200 bytes |
| Prove Time | 1-3s | <1ms | 5-10s |
| Verify Time | 10-50ms | <1ms | 5-10ms |
| Trusted Setup | No | No | Yes |
| Quantum Resistant | Yes | No | No |
| Zero-Knowledge | Yes | No | Yes |

## License

MIT

## References

- [zkSTARK Paper](https://eprint.iacr.org/2018/046.pdf)
- [StarkWare Documentation](https://starkware.co/stark/)
- [FRI Protocol](https://eccc.weizmann.ac.il/report/2017/134/)
