// Only standalone layout/injection code decodes arbitrary existing wire slots.
impl<T> Ptr32<T> {
    /// Preserve a raw field from a PE32 layout without validating its address.
    pub const fn from_addr(address: u32) -> Self {
        Self(address, PhantomData)
    }
}
impl<T> ConstPtr32<T> {
    /// Preserve a raw field from a PE32 layout without validating its address.
    pub const fn from_addr(address: u32) -> Self {
        Self(address, PhantomData)
    }
}
