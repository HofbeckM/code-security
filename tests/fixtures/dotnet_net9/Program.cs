// Synthetic sample for the build profile smoke test. No dependencies.
namespace Demo;

public static class Program
{
    public static int Main()
    {
        var unused = 42;
        try
        {
            Console.WriteLine(Greeting("world"));
        }
        catch (InvalidOperationException)
        {
        }
        return 0;
    }

    public static string Greeting(string name) => $"Hello, {name}";
}
