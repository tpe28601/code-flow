UINTN
EFIAPI
SampleLibHelper (
  IN UINTN  Value
  )
{
  return SampleLibInner (Value) + 1;
}

STATIC
UINTN
SampleLibInner (UINTN Value)
{
  return Value;
}
