/**
 * zkSTARK Authentication Library
 *
 * A complete zero-knowledge authentication system using zkSTARK proofs.
 * This library provides:
 * - Privacy-preserving authentication
 * - No trusted setup required
 * - Quantum-resistant security
 * - Transparent and verifiable proofs
 */

export { AuthCircuit, AuthStatement, AuthWitness, AuthCircuitBuilder } from './AuthCircuit';
export { AuthProver, AuthProof } from './AuthProver';
export { AuthVerifier, VerificationResult } from './AuthVerifier';

// Re-export field and polynomial types for convenience
export { FieldElement, STARK_PRIME } from '../field';
export { Polynomial } from '../polynomial';

/**
 * High-level API for zkSTARK authentication
 */
export class ZKStarkAuth {
  /**
   * Generate a new authentication proof
   *
   * @param secretKey - User's secret key (hex string)
   * @param challenge - Server-provided challenge (hex string)
   * @returns Promise<AuthProof> - Complete zkSTARK proof
   */
  static async generateAuthProof(
    secretKey: string,
    challenge: string
  ): Promise<import('./AuthProver').AuthProof> {
    const { AuthCircuitBuilder } = await import('./AuthCircuit');
    const { AuthProver } = await import('./AuthProver');

    // Generate signature hash
    const signatureHash = AuthCircuitBuilder.generateSignatureHash(secretKey, challenge);

    // Build statement (public inputs)
    const publicKey = this.derivePublicKey(secretKey);
    const statement = AuthCircuitBuilder.buildStatement(
      publicKey,
      challenge,
      signatureHash
    );

    // Build witness (private inputs)
    const witness = AuthCircuitBuilder.buildWitness(secretKey);

    // Generate proof
    const prover = new AuthProver(statement, witness, 128, 8);
    return await prover.generateProof();
  }

  /**
   * Verify an authentication proof
   *
   * @param proof - zkSTARK proof to verify
   * @param publicKey - Claimed public key (hex string)
   * @param challenge - Original challenge (hex string)
   * @returns Promise<boolean> - True if proof is valid
   */
  static async verifyAuthProof(
    proof: import('./AuthProver').AuthProof,
    publicKey: string,
    challenge: string
  ): Promise<boolean> {
    const { AuthCircuitBuilder } = await import('./AuthCircuit');
    const { AuthVerifier } = await import('./AuthVerifier');

    // Build statement from public inputs
    const statement = AuthCircuitBuilder.buildStatement(
      publicKey,
      challenge,
      proof.publicKey // signatureHash is in the proof
    );

    // Verify proof
    const verifier = new AuthVerifier(statement, 128);
    const result = await verifier.verify(proof);

    return result.isValid;
  }

  /**
   * Derive public key from secret key
   */
  static derivePublicKey(secretKey: string): string {
    const { AuthCircuitBuilder } = require('./AuthCircuit');
    const { FieldElement, STARK_PRIME } = require('../field');
    const { sha256 } = require('@noble/hashes/sha256');

    // Convert string to field element
    const bytes = new TextEncoder().encode(secretKey);
    const hashed = sha256(bytes);

    let value = 0n;
    for (let i = 0; i < 32; i++) {
      value = (value << 8n) | BigInt(hashed[i]);
    }

    const skField = new FieldElement(value % STARK_PRIME, STARK_PRIME);

    // Derive public key: pk = (sk^3 + sk) mod p
    const cubed = skField.mul(skField).mul(skField);
    const derived = cubed.add(skField);

    // Hash for additional one-way property
    const derivedBytes = this.fieldToBytes(derived);
    const pkHash = sha256(derivedBytes);

    return Array.from(pkHash)
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');
  }

  /**
   * Estimate proof generation time
   */
  static estimateProofTime(): {
    min: number;
    max: number;
    average: number;
  } {
    return {
      min: 500,    // 0.5 seconds
      max: 3000,   // 3 seconds
      average: 1500 // 1.5 seconds
    };
  }

  /**
   * Estimate proof size
   */
  static estimateProofSize(): {
    min: number;
    max: number;
    average: number;
  } {
    return {
      min: 10000,   // 10 KB
      max: 50000,   // 50 KB
      average: 25000 // 25 KB
    };
  }

  /**
   * Get security level information
   */
  static getSecurityInfo(): {
    securityBits: number;
    quantumResistant: boolean;
    trustedSetup: boolean;
    soundnessError: string;
  } {
    return {
      securityBits: 128,
      quantumResistant: true,
      trustedSetup: false,
      soundnessError: '2^-128'
    };
  }

  private static fieldToBytes(element: import('../field').FieldElement): Uint8Array {
    const hex = element.value.toString(16).padStart(64, '0');
    const bytes = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
    }
    return bytes;
  }
}
