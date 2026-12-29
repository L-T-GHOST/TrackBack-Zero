namespace TrackBackZero.Service;

/// <summary>Pause and resume. The choice survives a service restart. Call only while holding the gate.</summary>
internal sealed class MonitoringControl(SecurityLogSource source, string marker)
{
    public bool Paused { get; private set; } = File.Exists(marker);

    public void Set(bool paused)
    {
        if (paused == Paused) return;
        if (paused)
        {
            File.WriteAllText(marker, "");
            source.Pause();
        }
        else
        {
            File.Delete(marker);
            source.Resume();
        }
        Paused = paused;
    }
}
