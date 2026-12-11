// Catedral OS v304.0 — HAL física (I358).
//
// Drivers: chip fotônico 3D (UART), satélite LEO (REST), Svetoch (BLE/simulado).
// A validação física das leituras é formalizada em lean/ProductionHardware.lean.

pub mod hal;
pub mod leo;
pub mod photonic;
pub mod svetoch;

pub use hal::{PhiSensor, SensorConfig, SensorError, SensorPool, SensorResult};
pub use leo::LEOApiDriver;
pub use photonic::PhotonicChipDriver;
pub use svetoch::SvetochBluetoothDriver;
