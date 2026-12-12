use std::collections::{HashMap, HashSet, VecDeque};

use braid_proto::{DagNodeSpec, DagSpec, TaskStatus};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DagError {
    #[error("DAG contains duplicate node id '{0}'")]
    DuplicateNode(String),
    #[error("DAG node '{node}' depends on unknown node '{dep}'")]
    MissingDependency { node: String, dep: String },
    #[error("DAG contains a dependency cycle")]
    CycleDetected,
    #[error("DAG has no nodes")]
    EmptyDag,
}

/// Validates a DAG with Kahn's topological sort (ensures acyclic & all deps exist).
pub fn validate_dag(dag: &DagSpec) -> Result<Vec<String>, DagError> {
    if dag.nodes.is_empty() {
        return Err(DagError::EmptyDag);
    }

    let mut ids = HashSet::new();
    let mut in_degree: HashMap<String, usize> = HashMap::new();
    let mut dependents: HashMap<String, Vec<String>> = HashMap::new();

    for n in &dag.nodes {
        if !ids.insert(n.id.clone()) {
            return Err(DagError::DuplicateNode(n.id.clone()));
        }
        in_degree.insert(n.id.clone(), n.depends_on.len());
    }

    for n in &dag.nodes {
        for dep in &n.depends_on {
            if !ids.contains(dep) {
                return Err(DagError::MissingDependency {
                    node: n.id.clone(),
                    dep: dep.clone(),
                });
            }
            dependents.entry(dep.clone()).or_default().push(n.id.clone());
        }
    }

    let mut queue: VecDeque<String> = in_degree
        .iter()
        .filter(|(_, deg)| **deg == 0)
        .map(|(id, _)| id.clone())
        .collect();
    let mut order = Vec::with_capacity(dag.nodes.len());

    while let Some(curr) = queue.pop_front() {
        order.push(curr.clone());
        if let Some(children) = dependents.get(&curr) {
            for child in children {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(child.clone());
                    }
                }
            }
        }
    }

    if order.len() != dag.nodes.len() {
        return Err(DagError::CycleDetected);
    }
    Ok(order)
}

/// Returns all DAG nodes whose dependencies are `Completed` and that have not yet been queued.
pub fn ready_dag_nodes<'a>(
    dag: &'a DagSpec,
    node_statuses: &HashMap<String, TaskStatus>,
) -> Vec<&'a DagNodeSpec> {
    dag.nodes
        .iter()
        .filter(|n| {
            !node_statuses.contains_key(&n.id)
                && n.depends_on
                    .iter()
                    .all(|dep| node_statuses.get(dep) == Some(&TaskStatus::Completed))
        })
        .collect()
}

/// Computes aggregate DAG run status from individual node statuses.
pub fn evaluate_dag_status(
    dag: &DagSpec,
    node_statuses: &HashMap<String, TaskStatus>,
) -> TaskStatus {
    let mut any_failed = false;
    let mut any_attention = false;
    let mut any_waiting = false;
    let mut completed_count = 0usize;

    for n in &dag.nodes {
        match node_statuses.get(&n.id) {
            Some(TaskStatus::Completed) => completed_count += 1,
            Some(TaskStatus::NeedsAttention) => any_attention = true,
            Some(TaskStatus::Failed | TaskStatus::Cancelled) => any_failed = true,
            Some(TaskStatus::WaitingApproval) => any_waiting = true,
            _ => {}
        }
    }

    if completed_count == dag.nodes.len() {
        TaskStatus::Completed
    } else if any_attention {
        TaskStatus::NeedsAttention
    } else if any_failed && dag.fail_fast {
        TaskStatus::Failed
    } else if any_waiting {
        TaskStatus::WaitingApproval
    } else if any_failed && completed_count + 1 >= dag.nodes.len() {
        TaskStatus::Failed
    } else {
        TaskStatus::Running
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use braid_proto::{TaskSpec, WorkloadSpec};

    fn dummy_task(title: &str) -> TaskSpec {
        TaskSpec::new(
            title,
            WorkloadSpec::ComputeJob {
                command: "echo".into(),
                args: vec![title.into()],
                workdir: None,
                git_bundle: None,
                base_commit: None,
                env: Default::default(),
            },
        )
    }

    #[test]
    fn dag_fanout_fanin_and_cycle_rejection() {
        let dag = DagSpec {
            dag_id: "dag_1".into(),
            name: "cross-platform-ci".into(),
            fail_fast: true,
            nodes: vec![
                DagNodeSpec {
                    id: "win_build".into(),
                    depends_on: vec![],
                    task: dummy_task("win"),
                },
                DagNodeSpec {
                    id: "mac_review".into(),
                    depends_on: vec![],
                    task: dummy_task("mac"),
                },
                DagNodeSpec {
                    id: "merge_report".into(),
                    depends_on: vec!["win_build".into(), "mac_review".into()],
                    task: dummy_task("merge"),
                },
            ],
        };
        let order = validate_dag(&dag).unwrap();
        assert_eq!(order.len(), 3);
        assert_eq!(order[2], "merge_report");

        let mut statuses = HashMap::new();
        assert_eq!(ready_dag_nodes(&dag, &statuses).len(), 2);
        statuses.insert("win_build".into(), TaskStatus::Completed);
        statuses.insert("mac_review".into(), TaskStatus::Completed);
        let ready = ready_dag_nodes(&dag, &statuses);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].id, "merge_report");

        // Cycle must be rejected
        let cyclic = DagSpec {
            dag_id: "dag_bad".into(),
            name: "cyclic".into(),
            fail_fast: true,
            nodes: vec![
                DagNodeSpec {
                    id: "a".into(),
                    depends_on: vec!["b".into()],
                    task: dummy_task("a"),
                },
                DagNodeSpec {
                    id: "b".into(),
                    depends_on: vec!["a".into()],
                    task: dummy_task("b"),
                },
            ],
        };
        assert!(matches!(validate_dag(&cyclic), Err(DagError::CycleDetected)));
    }
}
