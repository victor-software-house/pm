//! Tests for nested `pm.toml` graphs.

use std::collections::BTreeMap;

use indoc::indoc;
use pm_core::{CoreError, Manifest, resolve_graph};

#[test]
fn resolves_nested_dependencies_in_topological_order() {
    let root = Manifest::parse(indoc! {r#"
        [packages.app_nu]
        source = "packslip:github.com/example/app-nu"
        version = "1.0.0"
        projection = "nu"
        mount = "app"
    "#})
    .expect("root manifest");

    let app_nested = Manifest::parse(indoc! {r#"
        [packages.core_nu]
        source = "packslip:github.com/example/core-nu"
        version = "0.5.0"
        projection = "nu"
        mount = "core"
    "#})
    .expect("nested manifest");

    let mut nested_map = BTreeMap::new();
    nested_map.insert("app_nu".to_owned(), app_nested);

    let graph = resolve_graph(&root, |pkg| Ok(nested_map.get(&pkg.key).cloned()))
        .expect("nested graph resolves");

    assert_eq!(graph.order, vec!["core_nu", "app_nu"]);
    assert_eq!(graph.packages["app_nu"].dependencies, vec!["core_nu"]);
    assert_eq!(graph.packages["core_nu"].requested_by, vec!["app_nu"]);
}

#[test]
fn deduplicates_identical_diamond_dependency() {
    let root = Manifest::parse(indoc! {r#"
        [packages.left]
        source = "packslip:github.com/example/left"
        version = "1.0.0"
        projection = "nu"

        [packages.right]
        source = "packslip:github.com/example/right"
        version = "1.0.0"
        projection = "nu"
    "#})
    .expect("root");

    let shared_dep = Manifest::parse(indoc! {r#"
        [packages.common]
        source = "packslip:github.com/example/common"
        version = "2.0.0"
        projection = "nu"
    "#})
    .expect("shared dep");

    let graph = resolve_graph(&root, |pkg| match pkg.key.as_str() {
        "left" | "right" => Ok(Some(shared_dep.clone())),
        _ => Ok(None),
    })
    .expect("identical diamond dep deduplicates cleanly");

    assert_eq!(graph.packages.len(), 3);
    assert_eq!(graph.packages["common"].requested_by, vec!["left", "right"]);
}

#[test]
fn rejects_conflicting_nested_version() {
    let root = Manifest::parse(indoc! {r#"
        [packages.left]
        source = "packslip:github.com/example/left"
        version = "1.0.0"
        projection = "nu"

        [packages.right]
        source = "packslip:github.com/example/right"
        version = "1.0.0"
        projection = "nu"
    "#})
    .expect("root");

    let left_nested = Manifest::parse(indoc! {r#"
        [packages.common]
        source = "packslip:github.com/example/common"
        version = "1.0.0"
        projection = "nu"
    "#})
    .expect("left nested");

    let right_nested = Manifest::parse(indoc! {r#"
        [packages.common]
        source = "packslip:github.com/example/common"
        version = "2.0.0"
        projection = "nu"
    "#})
    .expect("right nested");

    let err = resolve_graph(&root, |pkg| match pkg.key.as_str() {
        "left" => Ok(Some(left_nested.clone())),
        "right" => Ok(Some(right_nested.clone())),
        _ => Ok(None),
    })
    .expect_err("version conflict must fail");

    assert!(matches!(
        err,
        CoreError::NestedConflict {
            ref package,
            requester: _,
            reason: _,
        } if package == "common"
    ));
}

#[test]
fn rejects_dependency_cycle() {
    let root = Manifest::parse(indoc! {r#"
        [packages.alpha]
        source = "packslip:github.com/example/alpha"
        version = "1.0.0"
        projection = "nu"
    "#})
    .expect("root");

    let alpha_nested = Manifest::parse(indoc! {r#"
        [packages.beta]
        source = "packslip:github.com/example/beta"
        version = "1.0.0"
        projection = "nu"
    "#})
    .expect("alpha nested");

    let beta_nested = Manifest::parse(indoc! {r#"
        [packages.alpha]
        source = "packslip:github.com/example/alpha"
        version = "1.0.0"
        projection = "nu"
    "#})
    .expect("beta nested");

    let err = resolve_graph(&root, |pkg| match pkg.key.as_str() {
        "alpha" => Ok(Some(alpha_nested.clone())),
        "beta" => Ok(Some(beta_nested.clone())),
        _ => Ok(None),
    })
    .expect_err("dependency cycle must fail");

    assert!(matches!(err, CoreError::DependencyCycle { cycle: _ }));
}

#[test]
fn deduplicates_omitted_and_latest_floating_packslip_dependency() {
    let root = Manifest::parse(indoc! {r#"
        [packages.alpha]
        source = "packslip:github.com/example/alpha"
        version = "1.0.0"
        projection = "nu"

        [packages.shared]
        source = "packslip:github.com/example/shared"
        projection = "nu"
    "#})
    .expect("root");

    let alpha_nested = Manifest::parse(indoc! {r#"
        [packages.shared]
        source = "packslip:github.com/example/shared"
        version = "latest"
        projection = "nu"
    "#})
    .expect("alpha nested");

    let graph = resolve_graph(&root, |pkg| match pkg.key.as_str() {
        "alpha" => Ok(Some(alpha_nested.clone())),
        _ => Ok(None),
    })
    .expect("omitted and latest floating packslip versions must deduplicate");
    assert_eq!(graph.packages.len(), 2);
}
