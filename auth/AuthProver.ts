/**
 * Authentication zkSTARK Prover
 *
 * Generates zero-knowledge proofs for authentication statements.
 * The prover creates a cryptographic proof that can verify knowledge
 * of a secret key without revealing the secret itself.
 */

import { FieldElement, STARK_PRIME } from '../field';
import { Polynomial } from '../polynomial';
import { MerkleTree } from '../merkle';
import { sha256 } from '@noble/hashes/sha256';
import { AuthCircuit, AuthWitness, AuthStatement } from './AuthCircuit';

export interface AuthProof {
  // Core proof components
  commitment: Uint8Array;
  evaluations: FieldElement[];
  merkleProofs: string[];
  queryIndices: number[];

  // FRI protocol components for low-degree testing
  friCommitments: Uint8Array[];
  friEvaluations: FieldElement[][];

  // Metadata
  polynomialDegree: number;
  timestamp: number;
  publicKey: string;
  challenge: string;

  // Proof of work (optional anti-spam)
  nonce: number;
  difficulty: number;
}

export class AuthProver {
  private circuit: AuthCircuit;
  private witness: AuthWitness;
  private securityParameter: number;
  private blowupFactor: number;

  constructor(
    statement: AuthStatement,
    witness: AuthWitness,
    securityParameter: number = 128,
    blowupFactor: number = 8
  ) {
    this.circuit = new AuthCircuit(statement);
    this.witness = witness;
    this.securityParameter = securityParameter;
    this.blowupFactor = blowupFactor;
  }

  /**
   * Generate a complete zkSTARK proof for authentication
   */
  async generateProof(): Promise<AuthProof> {
    console.log('🔐 Starting zkSTARK proof generation...');
    const startTime = Date.now();

    // Step 1: Generate execution trace
    console.log('📊 Generating execution trace...');
    const trace = this.circuit.generateTrace(this.witness);

    // Step 2: Interpolate trace into polynomial
    console.log('🔢 Interpolating trace polynomial...');
    const tracePolynomial = this.interpolateTrace(trace);

    // Step 3: Compute constraint polynomials
    console.log('⚡ Computing constraint polynomials...');
    const constraintPolynomials = this.computeConstraintPolynomials(
      tracePolynomial,
      trace
    );

    // Step 4: Compose into single polynomial
    console.log('🔗 Composing polynomials...');
    const compositionPolynomial = this.composePolynomials(constraintPolynomials);

    // Step 5: Evaluate over extended domain (blowup)
    console.log('📈 Evaluating over extended domain...');
    const domain = this.getEvaluationDomain(
      compositionPolynomial.degree() * this.blowupFactor
    );
    const evaluations = domain.map(point => compositionPolynomial.evaluate(point));

    // Step 6: Commit to evaluations using Merkle tree
    console.log('🌲 Creating Merkle commitment...');
    const commitment = this.commitToEvaluations(evaluations);

    // Step 7: Generate Fiat-Shamir challenge
    console.log('🎲 Generating challenge...');
    const challenge = this.generateChallenge(commitment);

    // Step 8: Select query positions
    const numQueries = Math.ceil(this.securityParameter / Math.log2(domain.length));
    const queryIndices = this.generateQueryIndices(challenge, numQueries, domain.length);

    // Step 9: Get queried evaluations and Merkle proofs
    console.log('🔍 Generating query responses...');
    const queriedEvaluations = queryIndices.map(i => evaluations[i]);
    const merkleTree = new MerkleTree(evaluations.map(e => this.fieldToBytes(e)));
    const merkleProofs = queryIndices.map(i =>
      this.serializeMerkleProof(merkleTree.getProof(i))
    );

    // Step 10: Run FRI protocol for low-degree testing
    console.log('🔬 Running FRI protocol...');
    const { friCommitments, friEvaluations } = await this.runFriProtocol(
      compositionPolynomial,
      domain,
      challenge
    );

    // Step 11: Optional proof of work
    const { nonce, difficulty } = this.generateProofOfWork(commitment);

    const proof: AuthProof = {
      commitment,
      evaluations: queriedEvaluations,
      merkleProofs,
      queryIndices,
      friCommitments,
      friEvaluations,
      polynomialDegree: compositionPolynomial.degree(),
      timestamp: Date.now(),
      publicKey: this.circuit.statement.publicKey.value.toString(16),
      challenge: this.circuit.statement.challenge.value.toString(16),
      nonce,
      difficulty
    };

    const duration = Date.now() - startTime;
    console.log(`✅ Proof generated in ${duration}ms`);
    console.log(`📦 Proof size: ${this.estimateProofSize(proof)} bytes`);

    return proof;
  }

  /**
   * Interpolate trace points into a polynomial
   */
  private interpolateTrace(trace: FieldElement[]): Polynomial {
    const points: [FieldElement, FieldElement][] = trace.map((value, index) => [
      new FieldElement(BigInt(index), STARK_PRIME),
      value
    ]);

    return Polynomial.interpolate(points);
  }

  /**
   * Compute constraint polynomials from the circuit
   */
  private computeConstraintPolynomials(
    tracePolynomial: Polynomial,
    trace: FieldElement[]
  ): Polynomial[] {
    const constraints = this.circuit.getConstraints();
    const polynomials: Polynomial[] = [];

    for (const constraint of constraints) {
      const evaluations: FieldElement[] = [];

      // Evaluate constraint at each trace point
      for (let i = 0; i < trace.length; i++) {
        const constraintValue = constraint(trace);
        evaluations.push(constraintValue);
      }

      // Interpolate constraint evaluations
      const points: [FieldElement, FieldElement][] = evaluations.map((value, index) => [
        new FieldElement(BigInt(index), STARK_PRIME),
        value
      ]);

      polynomials.push(Polynomial.interpolate(points));
    }

    return polynomials;
  }

  /**
   * Compose multiple constraint polynomials into one
   */
  private composePolynomials(polynomials: Polynomial[]): Polynomial {
    if (polynomials.length === 0) {
      return Polynomial.zero(STARK_PRIME);
    }

    let result = polynomials[0];

    // Use random linear combination for soundness
    for (let i = 1; i < polynomials.length; i++) {
      const randomCoef = this.generateRandomFieldElement();
      result = result.add(polynomials[i].scalarMul(randomCoef));
    }

    return result;
  }

  /**
   * Generate evaluation domain with specified size
   */
  private getEvaluationDomain(size: number): FieldElement[] {
    const domainSize = this.nextPowerOfTwo(size);
    const generator = this.findPrimitiveRoot(domainSize);
    const domain: FieldElement[] = [];

    let current = FieldElement.one(STARK_PRIME);
    for (let i = 0; i < domainSize; i++) {
      domain.push(current);
      current = current.mul(generator);
    }

    return domain;
  }

  /**
   * Commit to evaluations using Merkle tree
   */
  private commitToEvaluations(evaluations: FieldElement[]): Uint8Array {
    const leaves = evaluations.map(e => this.fieldToBytes(e));
    const tree = new MerkleTree(leaves);
    return tree.getRoot();
  }

  /**
   * Generate Fiat-Shamir challenge from commitment
   */
  private generateChallenge(commitment: Uint8Array): bigint {
    const hash = sha256(commitment);
    let result = 0n;
    for (let i = 0; i < 32; i++) {
      result = (result << 8n) | BigInt(hash[i]);
    }
    return result % STARK_PRIME;
  }

  /**
   * Generate query indices using verifier's randomness
   */
  private generateQueryIndices(seed: bigint, count: number, max: number): number[] {
    const indices: number[] = [];
    let current = seed;

    while (indices.length < count) {
      const hash = sha256(this.bigIntToBytes(current));
      let value = 0n;
      for (let i = 0; i < 8; i++) {
        value = (value << 8n) | BigInt(hash[i]);
      }

      const index = Number(value % BigInt(max));
      if (!indices.includes(index)) {
        indices.push(index);
      }

      current = (current + 1n) % STARK_PRIME;
    }

    return indices;
  }

  /**
   * Run FRI protocol for low-degree testing
   * This proves that the committed polynomial has low degree
   */
  private async runFriProtocol(
    polynomial: Polynomial,
    domain: FieldElement[],
    challenge: bigint
  ): Promise<{ friCommitments: Uint8Array[], friEvaluations: FieldElement[][] }> {
    const commitments: Uint8Array[] = [];
    const evaluationsList: FieldElement[][] = [];
    let currentPoly = polynomial;
    let currentDomain = domain;

    // Iteratively fold polynomial until degree is small enough
    while (currentPoly.degree() > 16) {
      // Evaluate current polynomial over domain
      const evaluations = currentDomain.map(point => currentPoly.evaluate(point));
      evaluationsList.push(evaluations);

      // Commit to evaluations
      const commitment = this.commitToEvaluations(evaluations);
      commitments.push(commitment);

      // Generate folding challenge
      const foldingChallenge = new FieldElement(
        this.generateChallenge(commitment),
        STARK_PRIME
      );

      // Fold polynomial
      currentPoly = this.foldPolynomial(currentPoly, foldingChallenge);

      // Halve domain size
      currentDomain = currentDomain.filter((_, i) => i % 2 === 0);
    }

    // Add final small polynomial
    const finalEvaluations = currentDomain.map(point => currentPoly.evaluate(point));
    evaluationsList.push(finalEvaluations);
    commitments.push(this.commitToEvaluations(finalEvaluations));

    return { friCommitments: commitments, friEvaluations: evaluationsList };
  }

  /**
   * Fold polynomial for FRI protocol
   */
  private foldPolynomial(poly: Polynomial, alpha: FieldElement): Polynomial {
    const evenCoeffs: FieldElement[] = [];
    const oddCoeffs: FieldElement[] = [];

    for (let i = 0; i < poly.coefficients.length; i++) {
      if (i % 2 === 0) {
        evenCoeffs.push(poly.coefficients[i]);
      } else {
        oddCoeffs.push(poly.coefficients[i]);
      }
    }

    const evenPoly = new Polynomial(
      evenCoeffs.length > 0 ? evenCoeffs : [FieldElement.zero(STARK_PRIME)]
    );
    const oddPoly = new Polynomial(
      oddCoeffs.length > 0 ? oddCoeffs : [FieldElement.zero(STARK_PRIME)]
    );

    return evenPoly.add(oddPoly.scalarMul(alpha));
  }

  /**
   * Generate proof of work (optional anti-spam measure)
   */
  private generateProofOfWork(commitment: Uint8Array, difficulty: number = 12): {
    nonce: number;
    difficulty: number;
  } {
    let nonce = 0;
    const target = 2 ** (256 - difficulty);

    while (nonce < 1000000) {
      const data = new Uint8Array([...commitment, ...this.numberToBytes(nonce)]);
      const hash = sha256(data);
      const hashValue = this.bytesToBigInt(hash);

      if (hashValue < target) {
        return { nonce, difficulty };
      }

      nonce++;
    }

    return { nonce: 0, difficulty: 0 };
  }

  // Utility methods

  private nextPowerOfTwo(n: number): number {
    let power = 1;
    while (power < n) {
      power *= 2;
    }
    return power;
  }

  private findPrimitiveRoot(order: number): FieldElement {
    const phi = STARK_PRIME - 1n;
    const requiredOrder = phi / BigInt(order);

    for (let g = 2n; g < 1000n; g++) {
      const element = new FieldElement(g, STARK_PRIME);
      const powered = element.pow(requiredOrder);

      if (powered.equals(FieldElement.one(STARK_PRIME))) {
        return element;
      }
    }

    return new FieldElement(2n, STARK_PRIME);
  }

  private generateRandomFieldElement(): FieldElement {
    const randomBytes = new Uint8Array(32);
    crypto.getRandomValues(randomBytes);

    let value = 0n;
    for (const byte of randomBytes) {
      value = (value << 8n) | BigInt(byte);
    }

    return new FieldElement(value % STARK_PRIME, STARK_PRIME);
  }

  private fieldToBytes(element: FieldElement): Uint8Array {
    return this.bigIntToBytes(element.value);
  }

  private bigIntToBytes(value: bigint): Uint8Array {
    const hex = value.toString(16).padStart(64, '0');
    const bytes = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
    }
    return bytes;
  }

  private numberToBytes(n: number): Uint8Array {
    const bytes = new Uint8Array(4);
    bytes[0] = (n >> 24) & 0xff;
    bytes[1] = (n >> 16) & 0xff;
    bytes[2] = (n >> 8) & 0xff;
    bytes[3] = n & 0xff;
    return bytes;
  }

  private bytesToBigInt(bytes: Uint8Array): bigint {
    let value = 0n;
    for (const byte of bytes) {
      value = (value << 8n) | BigInt(byte);
    }
    return value;
  }

  private serializeMerkleProof(proof: any): string {
    return JSON.stringify({
      leaf: Array.from(proof.leaf),
      proof: proof.proof.map((p: any) => ({
        hash: Array.from(p.hash),
        position: p.position
      })),
      root: Array.from(proof.root)
    });
  }

  private estimateProofSize(proof: AuthProof): number {
    let size = 32; // commitment
    size += proof.evaluations.length * 32;
    size += proof.merkleProofs.reduce((sum, p) => sum + p.length, 0);
    size += proof.queryIndices.length * 4;
    size += proof.friCommitments.length * 32;
    size += proof.friEvaluations.reduce(
      (sum, evals) => sum + evals.length * 32,
      0
    );
    size += 100; // metadata

    return size;
  }
}
