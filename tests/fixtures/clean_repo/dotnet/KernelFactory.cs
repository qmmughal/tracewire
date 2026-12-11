using Microsoft.SemanticKernel;

namespace Contoso.Assistant;

public static class KernelFactory
{
    // Builds a kernel backed by Azure OpenAI.
    public static Kernel Create(string endpoint, string apiKey)
    {
        var builder = Kernel.CreateBuilder();
        builder.AddAzureOpenAIChatCompletion("gpt-4o", endpoint, apiKey);
        return builder.Build();
    }
}
