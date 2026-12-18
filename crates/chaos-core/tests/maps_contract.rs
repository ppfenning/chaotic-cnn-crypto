use std::sync::Arc;

use chaos_core::{
    CoreError, CustomMapFn, DEFAULT_RECIPE, FAST_RECIPE, MapKind, MapRegistry, MapSample, MapState,
};

struct XorShiftCustom;

impl CustomMapFn for XorShiftCustom {
    fn dim(&self) -> u8 {
        1
    }

    fn init(&self, seed: [u64; 4]) -> [i64; 3] {
        [(seed[0] | 1) as i64, 0, 0]
    }

    fn step(&self, state: &[i64; 3], pert: u64) -> ([i64; 3], MapSample) {
        let next = (state[0] as u64).rotate_left(13) ^ pert ^ 0x9e37_79b9_7f4a_7c15;
        (
            [next as i64, 0, 0],
            MapSample {
                words: [next, 0, 0],
                len: 1,
            },
        )
    }
}

#[test]
fn built_in_maps_are_pure_non_collapsing_and_extensible() {
    let reg = MapRegistry::default();
    let seed = [1, 2, 3, 4, 5, 6, 7, 8];
    let maps = reg
        .instantiate_recipe(&DEFAULT_RECIPE, &seed)
        .expect("valid recipe");
    assert_eq!(maps.len(), 6);

    for m in &maps {
        // Referential transparency: stepping the same immutable value twice matches
        assert_eq!(m.step(0x1234).1, m.step(0x1234).1);
        // 2,000 steps must not collapse to a constant fixed point (covers fixed Tinkerbell x^2 - y^2)
        let (final_state, last_samples) =
            (0_u64..2000).fold((m.clone(), Vec::new()), |(st, mut tail), i| {
                let (next, s) = st.step(i.wrapping_mul(0x517c_c1b7_2722_0a95));
                if i >= 1990 {
                    tail.push(s);
                }
                (next, tail)
            });
        let _ = final_state;
        assert!(last_samples.windows(2).any(|w| w[0] != w[1]));
    }

    // Duplicate maps get distinct trajectories via index domain separation
    let dups = reg
        .instantiate_recipe(&[0x01, 0x01], &seed)
        .expect("dup recipe");
    assert_ne!(dups[0].step(0).1, dups[1].step(0).1);

    // Custom map registration (0x80..=0xFF) vs unknown ID rejection
    assert_eq!(
        reg.instantiate_recipe(&[0x99], &seed).err(),
        Some(CoreError::UnknownMapId(0x99))
    );
    assert_eq!(
        reg.clone()
            .with_custom(0x01, Arc::new(XorShiftCustom))
            .err(),
        Some(CoreError::InvalidRecipe)
    );
    let custom_reg = reg
        .with_custom(0x80, Arc::new(XorShiftCustom))
        .expect("custom id");
    assert_eq!(
        custom_reg
            .instantiate_recipe(&[0x80], &seed)
            .expect("custom")
            .len(),
        1
    );
}

#[test]
fn recipe_constants_discriminants_and_dimensions_match_contract() {
    assert_eq!(MapKind::Henon as u8, 0x01);
    assert_eq!(MapKind::Ikeda as u8, 0x02);
    assert_eq!(MapKind::LorenzRk4 as u8, 0x03);
    assert_eq!(MapKind::Tinkerbell as u8, 0x04);
    assert_eq!(MapKind::Logistic as u8, 0x05);
    assert_eq!(MapKind::Chirikov as u8, 0x06);

    assert_eq!(DEFAULT_RECIPE, [0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
    assert_eq!(FAST_RECIPE, [0x01, 0x06]);

    let reg = MapRegistry::default();
    let seed = [10, 20, 30, 40, 50, 60, 70, 80];
    let maps: Vec<MapState> = reg
        .instantiate_recipe(&DEFAULT_RECIPE, &seed)
        .expect("default recipe");

    let expected = [
        (0x01_u8, 2_u8),
        (0x02_u8, 2_u8),
        (0x03_u8, 3_u8),
        (0x04_u8, 2_u8),
        (0x05_u8, 1_u8),
        (0x06_u8, 2_u8),
    ];

    for (map, (kind_id, dim)) in maps.iter().zip(expected) {
        assert_eq!(map.kind_id(), kind_id);
        assert_eq!(map.dim(), dim);
        let (_, sample) = map.step(0);
        assert_eq!(sample.len, dim);
        assert_eq!(sample.as_slice().len(), usize::from(dim));
    }

    let fast = reg
        .instantiate_recipe(&FAST_RECIPE, &seed)
        .expect("fast recipe");
    assert_eq!(fast.len(), 2);
    assert_eq!(fast[0].kind_id(), 0x01);
    assert_eq!(fast[1].kind_id(), 0x06);
}

#[test]
fn recipe_validation_enforces_bounds_and_id_ranges() {
    let reg = MapRegistry::default();
    let seed = [0_u64; 8];

    assert_eq!(
        reg.instantiate_recipe(&[], &seed).err(),
        Some(CoreError::InvalidRecipe)
    );
    assert_eq!(
        reg.instantiate_recipe(&[0x01; 16], &seed)
            .expect("16 maps valid")
            .len(),
        16
    );
    assert_eq!(
        reg.instantiate_recipe(&[0x01; 17], &seed).err(),
        Some(CoreError::InvalidRecipe)
    );

    assert_eq!(
        reg.instantiate_recipe(&[0x00], &seed).err(),
        Some(CoreError::UnknownMapId(0x00))
    );
    assert_eq!(
        reg.instantiate_recipe(&[0x07], &seed).err(),
        Some(CoreError::UnknownMapId(0x07))
    );
    assert_eq!(
        reg.instantiate_recipe(&[0x7F], &seed).err(),
        Some(CoreError::UnknownMapId(0x7F))
    );

    assert_eq!(
        reg.clone()
            .with_custom(0x7F, Arc::new(XorShiftCustom))
            .err(),
        Some(CoreError::InvalidRecipe)
    );
    let reg_hi = reg
        .with_custom(0xFF, Arc::new(XorShiftCustom))
        .expect("0xFF valid");
    let custom_maps = reg_hi
        .instantiate_recipe(&[0xFF], &seed)
        .expect("0xFF instantiates");
    assert_eq!(custom_maps[0].kind_id(), 0xFF);
    assert_eq!(custom_maps[0].dim(), 1);
    let (_, s1) = custom_maps[0].step(0xCAFE);
    let (_, s2) = custom_maps[0].step(0xCAFE);
    assert_eq!(s1, s2);
    assert_eq!(s1.as_slice().len(), 1);
}

#[test]
fn built_in_maps_do_not_collapse_even_with_zero_perturbation() {
    let reg = MapRegistry::default();
    let seed = [
        0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888,
    ];
    let maps = reg
        .instantiate_recipe(&DEFAULT_RECIPE, &seed)
        .expect("default recipe");

    for m in &maps {
        let (_, last_samples) = (0_u64..2000).fold((m.clone(), Vec::new()), |(st, mut tail), i| {
            let (next, s) = st.step(0);
            if i >= 1990 {
                tail.push(s);
            }
            (next, tail)
        });
        assert!(
            last_samples.windows(2).any(|w| w[0] != w[1]),
            "map kind 0x{:02x} collapsed under zero perturbation",
            m.kind_id()
        );
    }
}

#[test]
fn map_sample_as_slice_clamps_to_buffer_len() {
    let sample = MapSample {
        words: [11, 22, 33],
        len: 99,
    };
    assert_eq!(sample.as_slice(), &[11, 22, 33]);
}

#[test]
fn map_state_implements_zeroize_on_drop() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<MapState>();
}
