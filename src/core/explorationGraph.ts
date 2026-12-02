import type { ExplorationGraph, ExplorationNode, ExplorationSummary } from '../types.js';

export function createEmptyExplorationGraph(): ExplorationGraph {
  return { nodes: [] };
}

export function recordExplorationNode(
  graph: ExplorationGraph,
  node: Omit<ExplorationNode, 'nodeId' | 'timestamp'>,
): ExplorationNode {
  const created: ExplorationNode = {
    nodeId: `step-${graph.nodes.length + 1}`,
    timestamp: new Date().toISOString(),
    ...node,
  };
  graph.nodes.push(created);
  return created;
}

export function summarizeExplorationGraph(
  graph: ExplorationGraph,
  recordedExchanges: number,
): ExplorationSummary {
  let executed = 0;
  let skipped = 0;
  let blocked = 0;
  let errors = 0;

  for (const node of graph.nodes) {
    if (node.status === 'executed') executed++;
    else if (node.status === 'skipped' || node.status === 'cancelled') skipped++;
    else if (node.status === 'blocked') blocked++;
    else if (node.status === 'error') errors++;
  }

  return {
    totalSteps: graph.nodes.length,
    executed,
    skipped,
    blocked,
    errors,
    recordedExchanges,
  };
}
