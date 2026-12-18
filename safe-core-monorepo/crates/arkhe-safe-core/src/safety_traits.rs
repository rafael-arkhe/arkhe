use async_trait::async_trait;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafetyVerdict {
    Allowed,
    Rejected(String),
}

#[async_trait]
pub trait SafetyVerifier: Send + Sync {
    async fn verify(&self, action: &str, context: &str) -> SafetyVerdict;

    async fn verify_batch(&self, items: &[(&str, &str)]) -> Vec<SafetyVerdict> {
        let mut verdicts = Vec::with_capacity(items.len());
        for &(action, context) in items {
            verdicts.push(self.verify(action, context).await);
        }
        verdicts
    }
}

pub struct AlwaysAllow;

#[async_trait]
impl SafetyVerifier for AlwaysAllow {
    async fn verify(&self, _action: &str, _context: &str) -> SafetyVerdict {
        SafetyVerdict::Allowed
    }
}
