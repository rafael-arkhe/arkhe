use std::{
    future::{poll_fn, Future},
    pin::pin,
    task::Poll,
};

pub(crate) async fn opt<F: Future>(fut: Option<F>) -> Option<F::Output> {
    match fut {
        Some(f) => Some(f.await),
        None => None,
    }
}

pub(crate) async fn join2<F1: Future, F2: Future>(f1: F1, f2: F2) -> (F1::Output, F2::Output) {
    let mut f1 = pin!(f1);
    let mut f2 = pin!(f2);
    let mut out1: Option<F1::Output> = None;
    let mut out2: Option<F2::Output> = None;
    poll_fn(|cx| {
        if out1.is_none() {
            if let Poll::Ready(v) = f1.as_mut().poll(cx) {
                out1 = Some(v);
            }
        }
        if out2.is_none() {
            if let Poll::Ready(v) = f2.as_mut().poll(cx) {
                out2 = Some(v);
            }
        }
        if out1.is_some() && out2.is_some() {
            Poll::Ready((out1.take().unwrap(), out2.take().unwrap()))
        } else {
            Poll::Pending
        }
    })
    .await
}

pub(crate) async fn join5<F1, F2, F3, F4, F5>(
    f1: F1,
    f2: F2,
    f3: F3,
    f4: F4,
    f5: F5,
) -> (F1::Output, F2::Output, F3::Output, F4::Output, F5::Output)
where
    F1: Future,
    F2: Future,
    F3: Future,
    F4: Future,
    F5: Future,
{
    let ((r1, r2), ((r3, r4), r5)) = join2(join2(f1, f2), join2(join2(f3, f4), f5)).await;
    (r1, r2, r3, r4, r5)
}
