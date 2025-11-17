/**
 * Authentication Circuit for zkSTARK
 *
 * Defines the computational statement for authentication:
 * "I know a secret key that corresponds to this public key and can sign this challenge"
 *
 * This circuit proves knowledge of a secret without revealing it.
 */

import { FieldElement, STARK_PRIME } from '../field';
import { sha256 } from '@noble/hashes/sha256';

export interface AuthStatement {
  publicKey: FieldElement;
  challenge: FieldElement;
  timestamp: FieldElement;
  signatureHash: FieldElement;
}

export interface AuthWitness {
  secretKey: FieldElement;
  randomNonce: FieldElement;
}

export interface AuthCircuitConstraints {
  publicKeyDerivation: (witness: AuthWitness) => FieldElement;
  signatureGeneration: (witness: AuthWitness, challenge: FieldElement) => FieldElement;
  timestampValidity: (timestamp: FieldElement) => boolean;
}

export class AuthCircuit {
  statement: AuthStatement;

  constructor(statement: AuthStatement) {
    this.statement = statement;
  }

  /**
   * Generate execution trace for the authentication circuit
   * The trace shows step-by-step computation without revealing the secret
   */
  generateTrace(witness: AuthWitness): FieldElement[] {
    const trace: FieldElement[] = [];

    // Step 0: Initialize with secret key (will be hidden in proof)
    trace.push(witness.secretKey);

    // Step 1: Derive public key from secret
    const derivedPK = this.derivePublicKey(witness.secretKey);
    trace.push(derivedPK);

    // Step 2: Add random nonce for signature
    trace.push(witness.randomNonce);

    // Step 3: Combine challenge with nonce
    const challengeWithNonce = this.statement.challenge.add(witness.randomNonce);
    trace.push(challengeWithNonce);

    // Step 4: Generate signature component
    const sigComponent = this.generateSignatureComponent(
      witness.secretKey,
      challengeWithNonce
    );
    trace.push(sigComponent);

    // Step 5: Hash signature to get final signature
    const signatureHash = this.hashSignature(sigComponent);
    trace.push(signatureHash);

    // Step 6: Verify timestamp is recent
    trace.push(this.statement.timestamp);

    // Step 7: Final verification marker
    const isValid = this.verifyAll(derivedPK, signatureHash);
    trace.push(isValid);

    return trace;
  }

  /**
   * Define constraints that the trace must satisfy
   * These are the "rules" of the computation
   */
  getConstraints(): ((trace: FieldElement[]) => FieldElement)[] {
    return [
      // Constraint 1: Derived public key matches statement
      (trace: FieldElement[]) => {
        const derivedPK = trace[1];
        return derivedPK.sub(this.statement.publicKey);
      },

      // Constraint 2: Signature hash matches statement
      (trace: FieldElement[]) => {
        const signatureHash = trace[5];
        return signatureHash.sub(this.statement.signatureHash);
      },

      // Constraint 3: Timestamp is recent (within 5 minutes)
      (trace: FieldElement[]) => {
        const timestamp = trace[6];
        const currentTime = new FieldElement(BigInt(Date.now()), STARK_PRIME);
        const timeDiff = currentTime.sub(timestamp);
        const fiveMinutes = new FieldElement(BigInt(5 * 60 * 1000), STARK_PRIME);

        // If timeDiff > 5 minutes, constraint fails (returns non-zero)
        if (timeDiff.value > fiveMinutes.value) {
          return timeDiff;
        }
        return FieldElement.zero(STARK_PRIME);
      },

      // Constraint 4: Public key derivation is correct
      (trace: FieldElement[]) => {
        const secretKey = trace[0];
        const derivedPK = trace[1];
        const expectedPK = this.derivePublicKey(secretKey);
        return derivedPK.sub(expectedPK);
      },

      // Constraint 5: Signature component is correctly computed
      (trace: FieldElement[]) => {
        const secretKey = trace[0];
        const challengeWithNonce = trace[3];
        const sigComponent = trace[4];
        const expectedSig = this.generateSignatureComponent(secretKey, challengeWithNonce);
        return sigComponent.sub(expectedSig);
      }
    ];
  }

  /**
   * Derive public key from secret key using one-way function
   */
  private derivePublicKey(secretKey: FieldElement): FieldElement {
    // Use repeated squaring and hashing to create one-way function
    let current = secretKey;

    // Apply transformation: pk = (sk^3 + sk) mod p
    const cubed = current.mul(current).mul(current);
    const derived = cubed.add(current);

    // Hash the result for additional one-way property
    const bytes = this.fieldToBytes(derived);
    const hashed = sha256(bytes);
    return this.bytesToField(hashed);
  }

  /**
   * Generate signature component from secret key and challenge
   */
  private generateSignatureComponent(
    secretKey: FieldElement,
    challengeWithNonce: FieldElement
  ): FieldElement {
    // Signature = (sk * challenge + sk^2) mod p
    const term1 = secretKey.mul(challengeWithNonce);
    const term2 = secretKey.mul(secretKey);
    return term1.add(term2);
  }

  /**
   * Hash signature component to get final signature hash
   */
  private hashSignature(sigComponent: FieldElement): FieldElement {
    const bytes = this.fieldToBytes(sigComponent);
    const hashed = sha256(bytes);
    return this.bytesToField(hashed);
  }

  /**
   * Verify all components match
   */
  private verifyAll(derivedPK: FieldElement, signatureHash: FieldElement): FieldElement {
    const pkMatch = derivedPK.equals(this.statement.publicKey);
    const sigMatch = signatureHash.equals(this.statement.signatureHash);

    if (pkMatch && sigMatch) {
      return FieldElement.one(STARK_PRIME);
    }
    return FieldElement.zero(STARK_PRIME);
  }

  /**
   * Convert FieldElement to bytes for hashing
   */
  private fieldToBytes(element: FieldElement): Uint8Array {
    const hex = element.value.toString(16).padStart(64, '0');
    const bytes = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
    }
    return bytes;
  }

  /**
   * Convert bytes to FieldElement
   */
  private bytesToField(bytes: Uint8Array): FieldElement {
    let value = 0n;
    for (let i = 0; i < Math.min(bytes.length, 32); i++) {
      value = (value << 8n) | BigInt(bytes[i]);
    }
    return new FieldElement(value % STARK_PRIME, STARK_PRIME);
  }
}

/**
 * Helper functions for creating auth circuits
 */
export class AuthCircuitBuilder {
  /**
   * Build statement from public inputs
   */
  static buildStatement(
    publicKey: string,
    challenge: string,
    signatureHash: string
  ): AuthStatement {
    return {
      publicKey: this.stringToField(publicKey),
      challenge: this.stringToField(challenge),
      timestamp: new FieldElement(BigInt(Date.now()), STARK_PRIME),
      signatureHash: this.stringToField(signatureHash)
    };
  }

  /**
   * Build witness from private inputs
   */
  static buildWitness(secretKey: string): AuthWitness {
    return {
      secretKey: this.stringToField(secretKey),
      randomNonce: this.generateRandomField()
    };
  }

  /**
   * Generate signature hash for statement
   */
  static generateSignatureHash(secretKey: string, challenge: string): string {
    const skField = this.stringToField(secretKey);
    const chField = this.stringToField(challenge);
    const nonce = this.generateRandomField();

    const circuit = new AuthCircuit({
      publicKey: FieldElement.zero(STARK_PRIME),
      challenge: chField,
      timestamp: new FieldElement(BigInt(Date.now()), STARK_PRIME),
      signatureHash: FieldElement.zero(STARK_PRIME)
    });

    const challengeWithNonce = chField.add(nonce);
    const sigComponent = circuit['generateSignatureComponent'](skField, challengeWithNonce);
    const sigHash = circuit['hashSignature'](sigComponent);

    return sigHash.value.toString(16);
  }

  private static stringToField(str: string): FieldElement {
    // Convert string to field element via hashing
    const bytes = new TextEncoder().encode(str);
    const hashed = sha256(bytes);

    let value = 0n;
    for (let i = 0; i < 32; i++) {
      value = (value << 8n) | BigInt(hashed[i]);
    }

    return new FieldElement(value % STARK_PRIME, STARK_PRIME);
  }

  private static generateRandomField(): FieldElement {
    const randomBytes = new Uint8Array(32);
    crypto.getRandomValues(randomBytes);

    let value = 0n;
    for (const byte of randomBytes) {
      value = (value << 8n) | BigInt(byte);
    }

    return new FieldElement(value % STARK_PRIME, STARK_PRIME);
  }
}
