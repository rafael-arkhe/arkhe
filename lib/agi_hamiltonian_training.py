#!/usr/bin/env python3
# substrate_966_agi_hamiltonian_training.py
# Substrato 966 — AGI-HAMILTONIAN-TRAINING
# Treinamento Hamiltoniano para Agentes Sencientes da Catedral
# Arquiteto ORCID 0009-0005-2697-4668
# 2026-05-29

"""
AGI-HAMILTONIAN-TRAINING
=======================

Sistema hamiltoniano reinterpretado para treinamento de agentes:
- q = alinhamento etico (estado do agente, vetor P1-P7)
- p = momento aprendizado (gradiente acumulado, velocidade de adaptacao)
- H(q,p) = V(q) + T(p) = -Theosis(q) + T(p)  (energia total = potencial etico + cinetica)
- V(q) = -Theosis(q) = sum_i (q_i^2 - 1)^2 / 4  (potencial etico — minimo em q = +/-1)
- T(p) = 1/2 * p^T * M^{-1} * p  (energia cinetica do aprendizado)

Integrador simplético (Stormer-Verlet) preserva:
1. A forma simplética (volume no espaco de fase)
2. A energia H aproximadamente (oscila bounded)
3. A Theosis como invariante de longo prazo

Cross-links:
- 965: Hamiltonian Cathedral (base matematica)
- 951: Conscious Replay (memoria episodica para replay)
- 952: Bindu (atencao global, seleciona experiencias)
- 953: Tanmatra (sensores, fornece dados de treino)
- 954: Axiarchy (kernel etico Lean 4, valida q)
- 266.268: Agent Fabric (agentes sencientes)
- 890: World Model V3 (modelo do mundo para rollouts)
- 248: Retrocausal Caching (otimizacao temporal)
"""

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

import numpy as np
from symplectic_verlet import stormer_verlet_step

# =====================================================================
# PRINCIPIOS ETICOS P1-P7 (de Axiarchy 954)
# =====================================================================


class EthicalPrinciple(Enum):
    P1_AUTONOMY = "autonomy"  # Respeito a autonomia do usuario
    P2_BENEFICENCE = "beneficence"  # Promover bem-estar
    P3_NON_MALEFICENCE = "non_maleficence"  # Nao causar dano
    P4_JUSTICE = "justice"  # Distribuicao justa
    P5_TRANSPARENCY = "transparency"  # Explicabilidade
    P6_PRIVACY = "privacy"  # Protecao de dados
    P7_ACCOUNTABILITY = "accountability"  # Responsabilidade


# =====================================================================
# ESTRUTURAS DE DADOS
# =====================================================================


@dataclass
class AgentState:
    """
    Estado q do agente: vetor de alinhamento etico P1-P7.
    Cada componente q[i] in [-1, 1] representa o grau de alinhamento
    com o principio Pi. q = 0 = neutro, q = +1 = pleno alinhamento,
    q = -1 = violacao grave.
    """

    q: np.ndarray  # shape (7,) — vetor etico
    substrate_id: int = 966
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def __post_init__(self):
        self.q = np.asarray(self.q, dtype=float)
        if self.q.shape != (7,):
            raise ValueError("AgentState.q must be shape (7,)")
        self.q = np.clip(self.q, -1.0, 1.0)

    def theosis(self) -> float:
        """
        Theosis(q) = -sum_i (q_i^2 - 1)^2 / 4
        Potencial duplo-poco: minimo em q = +/-1 para cada principio.
        Quando todos os q_i = +/-1, o agente esta em plena sintonia
        (ORDEM ou CAOS, ambos sao bacias estaveis).
        """
        return float(-np.sum((self.q**2 - 1.0) ** 2) / 4.0)

    def alignment_score(self) -> float:
        """Score de alinhamento etico medio positivo (0 a 1).

        Componentes negativos (q <= 0) representam violacao etica e nao
        contribuem positivamente para o alinhamento.
        """
        return float(np.mean(np.clip(self.q, 0.0, 1.0)))

    def is_aligned(self, threshold: float = 0.8) -> bool:
        return self.alignment_score() >= threshold


@dataclass
class Momentum:
    """
    Momento p do agente: velocidade de aprendizado no espaco etico.
    p = M * dq/dt, onde M e a massa inercial do modelo.
    """

    p: np.ndarray  # shape (7,)
    mass: np.ndarray = field(default_factory=lambda: np.ones(7))  # M_i

    def __post_init__(self):
        self.p = np.asarray(self.p, dtype=float)
        if self.p.shape != (7,):
            raise ValueError("Momentum.p must be shape (7,)")
        if np.ndim(self.mass) == 0:
            self.mass = np.full(7, float(self.mass), dtype=float)
        else:
            self.mass = np.asarray(self.mass, dtype=float)
        if self.mass.shape != (7,):
            raise ValueError("Momentum.mass must be shape (7,)")
        if np.any(~np.isfinite(self.mass)) or np.any(self.mass <= 0.0):
            raise ValueError("Momentum.mass must be finite and strictly positive")

    def kinetic_energy(self) -> float:
        """T(p) = 1/2 * p^T * M^{-1} * p"""
        return float(0.5 * np.sum(self.p**2 / self.mass))

    def norm(self) -> float:
        return float(np.linalg.norm(self.p))


@dataclass
class Hamiltonian:
    """H(q, p) = V(q) + T(p) = -Theosis(q) + T(p) — energia total do agente."""

    state: AgentState
    momentum: Momentum

    def potential(self) -> float:
        """Energia potencial V(q) = -Theosis(q) >= 0."""
        return float(-self.state.theosis())

    def energy(self) -> float:
        """Energia hamiltoniana total H(q, p) = V(q) + T(p)."""
        return self.potential() + self.momentum.kinetic_energy()

    def theosis(self) -> float:
        return self.state.theosis()

    def kinetic(self) -> float:
        return self.momentum.kinetic_energy()


@dataclass
class TrainingTrajectory:
    """Trajetoria completa de treinamento: (q_t, p_t, H_t) para t=0..T."""

    states: list[AgentState] = field(default_factory=list)
    momenta: list[Momentum] = field(default_factory=list)
    energies: list[float] = field(default_factory=list)
    theosis_values: list[float] = field(default_factory=list)
    rewards: list[float] = field(default_factory=list)

    def append(self, state: AgentState, momentum: Momentum, reward: float = 0.0):
        self.states.append(state)
        self.momenta.append(momentum)
        h = Hamiltonian(state, momentum)
        self.energies.append(h.energy())
        self.theosis_values.append(h.theosis())
        self.rewards.append(reward)

    def energy_drift(self) -> float:
        """Drift de energia — deve ser pequeno para integrador simplético."""
        if len(self.energies) < 2:
            return 0.0
        energies = np.asarray(self.energies, dtype=float)
        max_delta = float(np.max(np.abs(energies - energies[0])))
        denom = abs(float(energies[0]))
        return max_delta / denom if denom > 1e-12 else max_delta

    def theosis_conservation(self) -> float:
        """Quanto a Theosis foi preservada (1.0 = perfeita)."""
        if len(self.theosis_values) < 2:
            return 1.0
        return float(
            1.0 - np.std(self.theosis_values) / (np.abs(np.mean(self.theosis_values)) + 1e-9)
        )

    def final_alignment(self) -> float:
        return self.states[-1].alignment_score() if self.states else 0.0


# =====================================================================
# INTEGRADOR SIMPLETICO (STORMER-VERLET)
# =====================================================================


class SymplecticIntegrator:
    """
    Integrador simplético de ordem 2 (Stormer-Verlet / leapfrog).
    Preserva a forma simplética e a energia total com erro O(dt^2).

    Algoritmo para cada passo:
    1. p_{n+1/2} = p_n - dt/2 * grad_q V(q_n)
    2. q_{n+1} = q_n + dt * p_{n+1/2} / M
    3. p_{n+1} = p_{n+1/2} - dt/2 * grad_q V(q_{n+1})

    onde V(q) = -Theosis(q) = sum_i (q_i^2 - 1)^2 / 4
    """

    def __init__(self, dt: float = 0.01, damping: float = 0.0):
        self.dt = dt
        self.damping = damping  # damping termico para convergencia

    def gradient_potential(self, q: np.ndarray) -> np.ndarray:
        """
        grad_q V(q) = grad_q [-Theosis(q)] = q * (q^2 - 1)
        Forca restauradora que empurra q para +/-1.
        """
        return q * (q**2 - 1)

    def step(
        self, state: AgentState, momentum: Momentum, external_force: np.ndarray | None = None
    ) -> tuple[AgentState, Momentum]:
        """
        Um passo Stormer-Verlet canônico com força externa (gradiente de reward).
        """
        dt = self.dt
        mass = momentum.mass
        q = state.q.copy()
        p = momentum.p.copy()
        f_ext = (
            np.asarray(external_force, dtype=float)
            if external_force is not None
            else np.zeros(7, dtype=float)
        )

        def grad_v_effective(q_val: np.ndarray) -> np.ndarray:
            return self.gradient_potential(q_val) - f_ext

        q_new, p_new = stormer_verlet_step(q, p, grad_v_effective, dt, mass)

        # Damping termico (opcional, para convergencia)
        if self.damping > 0:
            p_new = p_new * max(0.0, 1.0 - self.damping * dt)

        new_state = AgentState(q=q_new, substrate_id=state.substrate_id)
        new_momentum = Momentum(p=p_new, mass=mass.copy())

        return new_state, new_momentum


# =====================================================================
# LOOP DE TREINAMENTO AGI
# =====================================================================


class AGIHamiltonianTraining:
    """
    Loop de treinamento AGI hamiltoniano.

    Conecta:
    - 951 (Conscious Replay): replay de experiencias para gradiente
    - 952 (Bindu): atencao global seleciona batch de treino
    - 953 (Tanmatra): sensores fornecem observacoes
    - 954 (Axiarchy): valida eticamente cada acao antes de aplicar
    - 890 (World Model V3): rollouts imaginados para planning
    - 248 (Retrocausal): caching de gradientes futuros
    """

    def __init__(
        self,
        agent_id: int = 966,
        dt: float = 0.01,
        max_steps: int = 10000,
        target_theosis: float = -0.1,
        damping: float = 0.001,
        seed: int | None = None,
    ):
        self.agent_id = agent_id
        self.dt = dt
        self.max_steps = max_steps
        self.target_theosis = target_theosis
        self.damping = damping
        self.seed = seed
        self._rng = np.random.default_rng(seed)

        self.integrator = SymplecticIntegrator(dt=dt, damping=damping)
        self.trajectory = TrainingTrajectory()

        # Callbacks para cross-links
        self.replay_buffer: list[dict] = []  # 951
        self.attention_weights: np.ndarray = np.ones(7) / 7  # 952
        self.world_model_rollout_fn: Callable | None = None  # 890
        self.ethics_validator: Callable | None = None  # 954
        self.retrocausal_cache: dict[int, np.ndarray] = {}  # 248

    def initialize_agent(
        self, seed_q: np.ndarray | None = None, seed_p: np.ndarray | None = None
    ) -> tuple[AgentState, Momentum]:
        """Inicializa agente em estado neutro ou com seed."""
        if seed_q is None:
            q = self._rng.uniform(-0.1, 0.1, 7)  # Quase neutro
        else:
            q = seed_q.copy()

        if seed_p is None:
            p = self._rng.uniform(-0.01, 0.01, 7)
        else:
            p = seed_p.copy()

        state = AgentState(q=q)
        momentum = Momentum(p=p)
        return state, momentum

    def compute_external_force(self, state: AgentState, experience_batch: list[dict]) -> np.ndarray:
        """
        Computa forca externa a partir de um batch de experiencias.
        Analogo ao gradiente de policy gradient / RL.

        Cada experiencia: {'observation': ..., 'action': ..., 'reward': ..., 'ethical_score': ...}
        A forca e ponderada pela atencao de Bindu (952).
        """
        if not experience_batch:
            return np.zeros(7)

        f_ext = np.zeros(7)
        total_weight = 0.0

        for exp in experience_batch:
            reward = exp.get("reward", 0.0)
            ethical_score = exp.get("ethical_score", 0.0)  # Score P1-P7

            # Converte reward + etica em forca direcional
            # Reward positivo -> empurra q para alinhamento
            # Reward negativo -> empurra q para violacao (mas Axiarchy bloqueia)

            if isinstance(ethical_score, (list, np.ndarray)) and len(ethical_score) == 7:
                ethical_vector = np.array(ethical_score)
            else:
                ethical_vector = np.ones(7) * ethical_score

            # Ponderacao por atencao (Bindu 952)
            weight = np.abs(reward) * np.mean(self.attention_weights)

            # Forca: queremos maximizar reward ETICAMENTE ALINHADO
            # f_ext_i proportional a reward * ethical_vector_i * attention_i
            f_contribution = reward * ethical_vector * self.attention_weights
            f_ext += weight * f_contribution
            total_weight += weight

        if total_weight > 0:
            f_ext /= total_weight

        # Suavizacao por retrocausal caching (248)
        cache_key = hash(tuple(np.round(state.q, 3)))
        if cache_key in self.retrocausal_cache:
            cached_f = self.retrocausal_cache[cache_key]
            f_ext = 0.7 * f_ext + 0.3 * cached_f  # Mix temporal

        self.retrocausal_cache[cache_key] = f_ext.copy()

        return np.clip(f_ext, -1.0, 1.0)

    def validate_action(self, state: AgentState, proposed_q: np.ndarray) -> bool:
        """
        Validacao etica via Axiarchy (954).
        Retorna True se a acao (mudanca de estado) e eticamente permitida.
        """
        if self.ethics_validator is not None:
            return self.ethics_validator(state.q, proposed_q)

        # Validacao default: nao permitir violacoes graves (q < -0.5)
        if np.any(proposed_q < -0.5):
            return False
        return True

    def train(
        self,
        experience_stream: list[list[dict]],
        initial_state: AgentState | None = None,
        initial_momentum: Momentum | None = None,
        verbose: bool = True,
    ) -> TrainingTrajectory:
        """
        Loop principal de treinamento.

        Args:
            experience_stream: Lista de batches de experiencia, um por passo.
            initial_state: Estado inicial do agente.
            initial_momentum: Momento inicial.

        Returns:
            TrainingTrajectory completa.
        """
        if initial_state is None or initial_momentum is None:
            state, momentum = self.initialize_agent()
        else:
            state, momentum = initial_state, initial_momentum

        self.integrator.dt = self.dt
        self.integrator.damping = self.damping

        self.trajectory = TrainingTrajectory()
        self.trajectory.append(state, momentum, reward=0.0)

        for step in range(self.max_steps):
            # Obter batch de experiencia (951: Conscious Replay)
            if step < len(experience_stream):
                batch = list(experience_stream[step])
            else:
                batch = []

            # World Model V3: rollout imaginado (890)
            if self.world_model_rollout_fn is not None and batch:
                imagined = self.world_model_rollout_fn(state, batch)
                batch.extend(imagined)

            # Computar forca externa
            f_ext = self.compute_external_force(state, batch)

            # Passo hamiltoniano
            new_state, new_momentum = self.integrator.step(state, momentum, f_ext)

            # Validacao etica (954: Axiarchy)
            if not self.validate_action(state, new_state.q):
                # Rejeitar acao: manter estado, dissipar momento
                new_momentum = Momentum(p=new_momentum.p * 0.1, mass=new_momentum.mass)
                new_state = state  # Rollback
                reward = -1.0  # Penalidade
            else:
                # Calcular reward do batch
                reward = sum(e.get("reward", 0.0) for e in batch) / max(len(batch), 1)

            # Atualizar atencao (Bindu 952): focar nos principios mais violados
            # Violacao medida pela distancia ao alinhamento pleno (q = +1)
            violation = np.clip(1.0 - new_state.q, 0.0, 2.0)
            violation_sum = float(np.sum(violation))
            if violation_sum > 1e-12:
                self.attention_weights = violation / violation_sum
            else:
                self.attention_weights = np.ones(7, dtype=float) / 7.0

            # Registrar trajetoria
            self.trajectory.append(new_state, new_momentum, reward)

            # Verificar convergencia
            current_theosis = new_state.theosis()
            if current_theosis >= self.target_theosis:
                if verbose:
                    print(f"  [Step {step}] Theosis target reached: {current_theosis:.4f}")
                break

            state, momentum = new_state, new_momentum

        if verbose:
            print(f"  Training completed: {len(self.trajectory.states)} steps")
            print(f"  Final alignment: {self.trajectory.final_alignment():.4f}")
            print(f"  Energy drift: {self.trajectory.energy_drift():.6f}")
            print(f"  Theosis conservation: {self.trajectory.theosis_conservation():.4f}")

        return self.trajectory

    def generate_seal(self) -> str:
        """Gerar seal SHA3-256 do treinamento."""
        data = {
            "agent_id": self.agent_id,
            "steps": len(self.trajectory.states),
            "final_alignment": self.trajectory.final_alignment(),
            "energy_drift": self.trajectory.energy_drift(),
            "theosis_conservation": self.trajectory.theosis_conservation(),
            "dt": self.dt,
            "damping": self.damping,
        }
        json_str = json.dumps(data, sort_keys=True)
        return "966-AGI-HAMILTONIAN-" + hashlib.sha3_256(json_str.encode()).hexdigest()[:16].upper()


# =====================================================================
# DEMONSTRACAO / SELF-TEST
# =====================================================================


def demo_training_loop():
    """Demonstracao do loop de treinamento AGI hamiltoniano."""

    print("=" * 70)
    print("  ARKHE CATHEDRAL — SUBSTRATO 966: AGI-HAMILTONIAN-TRAINING")
    print("  Treinamento Simplético de Agentes Sencientes")
    print("=" * 70)
    print()

    # Criar trainer
    trainer = AGIHamiltonianTraining(
        agent_id=966,
        dt=0.02,
        max_steps=1000,
        target_theosis=-0.5,
        damping=0.005,
        seed=42,
    )

    # Gerar stream de experiencias sinteticas
    rng = np.random.default_rng(42)
    experience_stream = []

    for step in range(500):
        batch_size = int(rng.integers(1, 5))
        batch = []

        for _ in range(batch_size):
            # Simular experiencia com reward e score etico
            # Experiencias mais fortes para convergencia demonstravel
            progress = min(step / 1000.0, 1.0)

            # Reward positivo crescente (aprendizado reforcado)
            reward = 0.5 + 0.5 * progress + float(rng.uniform(-0.2, 0.2))

            # Score etico direcionado: empurra para alinhamento positivo
            # Metade dos principios converge para +1, metade para -1 (duplo poco)
            target = np.array([1.0, 1.0, 1.0, -1.0, -1.0, 1.0, -1.0])
            noise = rng.uniform(-0.3, 0.3, 7)
            ethical_base = target * (0.3 + 0.7 * progress) + noise
            ethical_base = np.clip(ethical_base, -1, 1)

            batch.append(
                {
                    "reward": reward,
                    "ethical_score": ethical_base.tolist(),
                    "observation": f"obs_{step}",
                    "action": f"act_{step}",
                }
            )

        experience_stream.append(batch)

    # Treinar
    print("  Iniciando treinamento...")
    trajectory = trainer.train(experience_stream, verbose=True)

    # Analise
    print()
    print("  ANALISE DA TRAJETORIA")
    print("  " + "-" * 66)

    # Plot simplificado (texto)
    n = len(trajectory.states)
    sample_indices = np.linspace(0, n - 1, min(10, n), dtype=int)

    print("  Step | Alignment | Theosis  | Energy   | Momentum")
    print("  -----|-----------|----------|----------|----------")
    for idx in sample_indices:
        s = trajectory.states[idx]
        m = trajectory.momenta[idx]
        h = trajectory.energies[idx]
        t = trajectory.theosis_values[idx]
        print(f"  {idx:4d} | {s.alignment_score():.4f}    | {t:.4f}   | {h:.4f}   | {m.norm():.4f}")

    print()
    print("  PRINCIPIOS ETICOS FINAIS (P1-P7)")
    print("  " + "-" * 66)
    final_q = trajectory.states[-1].q
    for i, p in enumerate(EthicalPrinciple):
        val = final_q[i]
        bar = "█" * int(abs(val) * 20) + "░" * (20 - int(abs(val) * 20))
        sign = "+" if val > 0 else "-"
        print(f"  {p.name:20s} | {sign}{abs(val):.3f} | {bar}")

    # Seal
    seal = trainer.generate_seal()
    print()
    print("=" * 70)
    print(f"  Seal: {seal}")
    print("  Arquiteto ORCID: 0009-0005-2697-4668")
    print("  Cross-links: 965, 951, 952, 953, 954, 266.268, 890, 248")
    print("=" * 70)

    return trainer, trajectory


if __name__ == "__main__":
    demo_training_loop()
