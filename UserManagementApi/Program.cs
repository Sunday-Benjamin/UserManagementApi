using System.Collections.Concurrent;

using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

static IResult ValidationError(params (string key, string error)[] errors)
{
    var dict = errors
        .GroupBy(e => e.key, e => e.error)
        .ToDictionary(g => g.Key, g => g.ToArray());
    return Results.ValidationProblem(dict);
}

static string PartitionKeyFrom(HttpContext ctx)
{
    if (ctx.Request.Headers.TryGetValue("X-Api-Key", out var key))
        return "apikey:" + key.ToString();

    return "ip:" + (ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown");
}
var builder = WebApplication.CreateBuilder(args);

builder.Services.AddAuthentication(ApiKeyAuthHandler.SchemeName)
    .AddScheme<AuthenticationSchemeOptions, ApiKeyAuthHandler>(ApiKeyAuthHandler.SchemeName, _ => { });

builder.Services.AddAuthorization();

// Rate limiting: fixed window 30 req/min per API key (fallback to IP)

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

    options.AddPolicy("per-client-fixed", httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: PartitionKeyFrom(httpContext),
            
        factory: _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 30,
            Window = TimeSpan.FromMinutes(1),
            QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
            QueueLimit = 0
        }));
    });

var app = builder.Build();

// Pipeline
app.UseMiddleware<RequestLoggingMiddleware>();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();


var users = app.MapGroup("/users")
               .RequireAuthorization()
               .RequireRateLimiting("per-client-fixed");

// GET /users
users.MapGet("/", () =>
{
    var all = UsersStore.GetAll();
    return Results.Ok(all);
});

// GET /users/id
users.MapGet("/{id}", (int id) =>
{
    var user = UsersStore.GetById(id);
    if(user is null)
        return Results.NotFound();
    return Results.Ok(user);
});

// POST /users
users.MapPost("/", (UserDto dto) =>
{
    if (string.IsNullOrWhiteSpace(dto.Name))
        return ValidationError(("name", "Name is required."));
    if (dto.Age < 0 || dto.Age > 150)
        return ValidationError(("age", "Age must be between 0 and 150."));

    var created = UsersStore.Create(dto.Name.Trim(), dto.Age);
    return Results.Created($"/users/{created.Id}", created);
});

// PUT /users/{id}
users.MapPut("/{id:int}", (int id, UserDto dto) =>
{
    if (string.IsNullOrWhiteSpace(dto.Name))
        return ValidationError(("name", "Name is required."));
    if (dto.Age < 0 || dto.Age > 150)
        return ValidationError(("age", "Age must be between 0 and 150."));

    var updated = UsersStore.Update(id, dto.Name.Trim(), dto.Age);
    return updated is null ? Results.NotFound() : Results.Ok(updated);
});


//DELETE /users/{id}
users.MapDelete("/{id:int}", (int id) =>
{
    var ok = UsersStore.Delete(id);
    return ok ? Results.NoContent() : Results.NotFound();
});



app.MapGet("/", () => "Hello World!");

app.Run();

public record User(int Id, string Name, int Age);
public record UserDto(string Name, int Age);

static class UsersStore
{
    
    private static readonly ConcurrentDictionary<int, User> _users = new();
    private static int _nextId = 0; // still use Interlocked for unique IDs
    
    public static IEnumerable<User> GetAll()
    {
        // Enumeration is thread-safe and represents a moment-in-time snapshot.
        // We materialize to an array and sort for stable output.
        return _users.Values
                     .OrderBy(u => u.Id)
                     .ToArray();
    }
    
    public static User? GetById(int id)
    {
        return _users.TryGetValue(id, out var user) ? user : null;
    }

    public static User Create(string name, int age)
    {
        var id = Interlocked.Increment(ref _nextId);
        var user = new User(id, name, age);

        // Should always succeed because ids are monotonically increasing.
        _users.TryAdd(id, user);
        return user;
    }
    
    public static User? Update(int id, string name, int age)
    {
        // We want 404 if the user doesn't exist. We also want the update to be atomic.
        // Use a CAS (compare-and-swap) loop with TryUpdate to avoid lost updates.
        while (true)
        {
            if (!_users.TryGetValue(id, out var existing))
                return null;
                
            var updated = existing with { Name = name, Age = age };

            if (_users.TryUpdate(id, updated, existing))
                return updated;

            // Another thread changed the value; retry with the new current value.
        }
    }

    public static bool Delete(int id)
    {
        return _users.TryRemove(id, out _);
    }
}


public sealed class ApiKeyAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    public const string SchemeName = "ApiKey";
    private readonly IConfiguration _config;

    public ApiKeyAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        IConfiguration config) : base(options, logger, encoder)
    {
        _config = config;
    }

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue("X-Api-Key", out var provided))
        {
            return Task.FromResult(AuthenticateResult.Fail("Missing X-Api-Key header."));
        }

        var expected = _config["Auth:ApiKey"] ?? "local-dev-key";

        if (!string.Equals(provided.ToString(), expected, StringComparison.Ordinal))
        {
            return Task.FromResult(AuthenticateResult.Fail("Invalid API key."));
        }
        
        var claims = new[] { new Claim(ClaimTypes.NameIdentifier, "apikey:" + provided) };
        var identity = new ClaimsIdentity(claims, SchemeName);
        var principal = new ClaimsPrincipal(identity);
        var ticket = new AuthenticationTicket(principal, SchemeName);

        return Task.FromResult(AuthenticateResult.Success(ticket));
    }
}


public sealed class RequestLoggingMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<RequestLoggingMiddleware> _logger;

    public RequestLoggingMiddleware(RequestDelegate next, ILogger<RequestLoggingMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    
    public async Task Invoke(HttpContext context)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            await _next(context);
        }
        finally
        {
            sw.Stop();
            
            _logger.LogInformation(
                "HTTP {Method} {Path} responded {StatusCode} in {Elapsed} ms",
                context.Request.Method,
                context.Request.Path,
                context.Response?.StatusCode,
                sw.ElapsedMilliseconds
            );
        }
    }
}






