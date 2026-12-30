// Only standalone layout/injection code decodes arbitrary existing wire slots.
impl<T> Ptr32<T> {
    pub const fn from_addr(address: u32) -> Self {
        Self(address, PhantomData)
    }
}
impl<T> ConstPtr32<T> {
    pub const fn from_addr(address: u32) -> Self {
        Self(address, PhantomData)
    }
}
