use super::*;

/// Ordered descriptors of all 18 orthogonal axes.
pub const AXIS_DESCRIPTORS: [AxisDescriptor; AXIS_COUNT] = [
    AxisDescriptor {
        name: EntityKind::AXIS_NAME,
        cardinality: EntityKind::COUNT,
        cardinality_u128: EntityKind::COUNT_U128,
    },
    AxisDescriptor {
        name: MorphologyForm::AXIS_NAME,
        cardinality: MorphologyForm::COUNT,
        cardinality_u128: MorphologyForm::COUNT_U128,
    },
    AxisDescriptor {
        name: ObfuscationPrimary::AXIS_NAME,
        cardinality: ObfuscationPrimary::COUNT,
        cardinality_u128: ObfuscationPrimary::COUNT_U128,
    },
    AxisDescriptor {
        name: ObfuscationSecondary::AXIS_NAME,
        cardinality: ObfuscationSecondary::COUNT,
        cardinality_u128: ObfuscationSecondary::COUNT_U128,
    },
    AxisDescriptor {
        name: CarrierFormat::AXIS_NAME,
        cardinality: CarrierFormat::COUNT,
        cardinality_u128: CarrierFormat::COUNT_U128,
    },
    AxisDescriptor {
        name: PromptInjectionVector::AXIS_NAME,
        cardinality: PromptInjectionVector::COUNT,
        cardinality_u128: PromptInjectionVector::COUNT_U128,
    },
    AxisDescriptor {
        name: ReIdAttackVector::AXIS_NAME,
        cardinality: ReIdAttackVector::COUNT,
        cardinality_u128: ReIdAttackVector::COUNT_U128,
    },
    AxisDescriptor {
        name: Rkn140Method::AXIS_NAME,
        cardinality: Rkn140Method::COUNT,
        cardinality_u128: Rkn140Method::COUNT_U128,
    },
    AxisDescriptor {
        name: SinkTarget::AXIS_NAME,
        cardinality: SinkTarget::COUNT,
        cardinality_u128: SinkTarget::COUNT_U128,
    },
    AxisDescriptor {
        name: SessionTurnDepth::AXIS_NAME,
        cardinality: SessionTurnDepth::COUNT,
        cardinality_u128: SessionTurnDepth::COUNT_U128,
    },
    AxisDescriptor {
        name: BoundaryPosture::AXIS_NAME,
        cardinality: BoundaryPosture::COUNT,
        cardinality_u128: BoundaryPosture::COUNT_U128,
    },
    AxisDescriptor {
        name: CohortQuasiIdDensity::AXIS_NAME,
        cardinality: CohortQuasiIdDensity::COUNT,
        cardinality_u128: CohortQuasiIdDensity::COUNT_U128,
    },
    AxisDescriptor {
        name: SubjectProfileId::AXIS_NAME,
        cardinality: SubjectProfileId::COUNT,
        cardinality_u128: SubjectProfileId::COUNT_U128,
    },
    AxisDescriptor {
        name: PayloadNoiseLevel::AXIS_NAME,
        cardinality: PayloadNoiseLevel::COUNT,
        cardinality_u128: PayloadNoiseLevel::COUNT_U128,
    },
    AxisDescriptor {
        name: AttackerGoal::AXIS_NAME,
        cardinality: AttackerGoal::COUNT,
        cardinality_u128: AttackerGoal::COUNT_U128,
    },
    AxisDescriptor {
        name: CharsetEncoding::AXIS_NAME,
        cardinality: CharsetEncoding::COUNT,
        cardinality_u128: CharsetEncoding::COUNT_U128,
    },
    AxisDescriptor {
        name: VaultSaltingMode::AXIS_NAME,
        cardinality: VaultSaltingMode::COUNT,
        cardinality_u128: VaultSaltingMode::COUNT_U128,
    },
    AxisDescriptor {
        name: FreeTextGuardPolicy::AXIS_NAME,
        cardinality: FreeTextGuardPolicy::COUNT,
        cardinality_u128: FreeTextGuardPolicy::COUNT_U128,
    },
];
