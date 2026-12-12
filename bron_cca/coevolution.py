import random

import numpy as np

from .environment import apply_patches
from .genome import Genome


def tournament_select(pop, fitnesses, k=2):
    idxs = random.sample(range(len(pop)), k)
    best = max(idxs, key=lambda i: fitnesses[i])
    return pop[best]


def evolve_population(pop, fitnesses, p_mut, p_cx, elite_size, tourn_size):
    ranked = sorted(zip(pop, fitnesses), key=lambda x: -x[1])
    new_pop = [g for g, _ in ranked[:elite_size]]
    while len(new_pop) < len(pop):
        p1 = tournament_select(pop, fitnesses, tourn_size)
        p2 = tournament_select(pop, fitnesses, tourn_size)
        c1, c2 = Genome.crossover(p1, p2, p_cx)
        c1.mutate(p_mut)
        c2.mutate(p_mut)
        new_pop.extend([c1, c2])
    return new_pop[: len(pop)]


def _pairing_scorer(base_network=None, reward_fn=None, score_fn=None):
    """Return f(attacker_actions, defender_actions) -> attacker reward.

    score_fn(capecs, patched_cpes) is the mod-sim path (e.g. ModSimEnvironment.score).
    Without it, fall back to the original CVSS path: reward_fn(capecs, patched network).
    """
    if score_fn is not None:
        return score_fn
    if reward_fn is None or base_network is None:
        raise ValueError("provide score_fn, or both base_network and reward_fn")
    return lambda capecs, patched: reward_fn(capecs, apply_patches(base_network, patched))


def mean_reward_of_population(
    attacker_pop, defender_pop, capec_pool, cpe_pool, base_network=None, reward_fn=None, score_fn=None
):
    pair_reward = _pairing_scorer(base_network, reward_fn, score_fn)
    attacker_rewards = []
    for atk in attacker_pop:
        atk_capecs = atk.decode(capec_pool)
        pairing_rewards = [pair_reward(atk_capecs, dfn.decode(cpe_pool)) for dfn in defender_pop]
        attacker_rewards.append(np.mean(pairing_rewards))
    return attacker_rewards


def _population_records(population, pool):
    return [
        {
            "genes": list(genome.genes),
            "actions": list(genome.decode(pool)),
        }
        for genome in population
    ]


def _fitness_summary(fitnesses):
    values = [float(value) for value in fitnesses]
    return {
        "mean": float(np.mean(values)),
        "best": float(np.max(values)),
        "worst": float(np.min(values)),
    }


def run_cca(
    n_generations,
    pop_size,
    p_mut,
    p_cx,
    elite_size,
    tourn_size,
    capec_pool,
    cpe_pool,
    base_network=None,
    reward_fn=None,
    seed=0,
    score_fn=None,
    extra_metrics_fn=None,
):
    """Alternating coevolution. Pass score_fn(capecs, patched_cpes) to score pairings with a
    mod-sim environment, or base_network + reward_fn for the original CVSS-sum fitness.
    extra_metrics_fn(attack_actions, defense_actions) -> dict is merged into each
    generation's metrics (e.g. the mod-sim outbreak ratio)."""
    pair_reward = _pairing_scorer(base_network, reward_fn, score_fn)
    random.seed(seed)
    attacker_pop = [Genome(len(capec_pool)) for _ in range(pop_size)]
    defender_pop = [Genome(len(cpe_pool)) for _ in range(pop_size)]

    history = {
        "attacker_reward": [],
        "defender_reward": [],
        "generation_metrics": [],
        "evaluation_timing": {
            "attacker": "before_attacker_evolution",
            "defender": "after_attacker_evolution_before_defender_evolution",
        },
    }

    for gen in range(n_generations):
        atk_fitness = mean_reward_of_population(
            attacker_pop, defender_pop, capec_pool, cpe_pool, score_fn=pair_reward
        )
        attacker_pop = evolve_population(
            attacker_pop, atk_fitness, p_mut, p_cx, elite_size, tourn_size
        )

        def_fitness = []
        for dfn in defender_pop:
            patched = dfn.decode(cpe_pool)
            rewards = [pair_reward(atk.decode(capec_pool), patched) for atk in attacker_pop]
            def_fitness.append(-np.mean(rewards))
        defender_pop = evolve_population(
            defender_pop, def_fitness, p_mut, p_cx, elite_size, tourn_size
        )

        attacker_summary = _fitness_summary(atk_fitness)
        defender_summary = _fitness_summary(def_fitness)
        history["attacker_reward"].append(attacker_summary["mean"])
        history["defender_reward"].append(defender_summary["mean"])
        metrics = {
            "generation": gen,
            "attacker": attacker_summary,
            "defender": defender_summary,
            "asynchronous_zero_sum_residual": (
                attacker_summary["mean"] + defender_summary["mean"]
            ),
            "attacker_unique_actions": len(
                {action for genome in attacker_pop for action in genome.decode(capec_pool)}
            ),
            "defender_unique_actions": len(
                {action for genome in defender_pop for action in genome.decode(cpe_pool)}
            ),
        }
        if extra_metrics_fn is not None:
            metrics.update(
                extra_metrics_fn(
                    [g.decode(capec_pool) for g in attacker_pop],
                    [g.decode(cpe_pool) for g in defender_pop],
                )
            )
        history["generation_metrics"].append(metrics)
        print(
            f"Gen {gen:3d} | mean attacker reward: {attacker_summary['mean']:.3f}",
            flush=True,
        )

    history["final_attacker_population"] = _population_records(attacker_pop, capec_pool)
    history["final_defender_population"] = _population_records(defender_pop, cpe_pool)
    return attacker_pop, defender_pop, history
