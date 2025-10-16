using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi.Models;

namespace VeiculosApi
{
    // Tipos usados pela API
    public record Veiculo(int Id, string Placa, string Modelo, int Ano);
    public record LoginRequest(string Username, string Password);

    public static class Roles
    {
        public const string Admin = "Admin";
    }

    public partial class Program
    {
        public static void Main(string[] args)
        {
            var builder = WebApplication.CreateBuilder(args);

            // ===== JWT =====
            var jwt = builder.Configuration.GetSection("Jwt");
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwt["Key"]!));

            builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
                .AddJwtBearer(o =>
                {
                    o.TokenValidationParameters = new TokenValidationParameters
                    {
                        ValidateIssuer = true,
                        ValidateAudience = true,
                        ValidateLifetime = true,
                        ValidateIssuerSigningKey = true,
                        ValidIssuer = jwt["Issuer"],
                        ValidAudience = jwt["Audience"],
                        IssuerSigningKey = key,
                        ClockSkew = TimeSpan.Zero
                    };
                });

            builder.Services.AddAuthorization();

            // ===== Swagger (com Bearer) =====
            builder.Services.AddEndpointsApiExplorer();
            builder.Services.AddSwaggerGen(c =>
            {
                c.SwaggerDoc("v1", new() { Title = "Veículos API", Version = "v1" });
                var scheme = new OpenApiSecurityScheme
                {
                    Name = "Authorization",
                    Type = SecuritySchemeType.Http,
                    Scheme = "bearer",
                    BearerFormat = "JWT",
                    In = ParameterLocation.Header,
                    Description = "Use: Bearer {seu_token}"
                };
                c.AddSecurityDefinition("Bearer", scheme);
                c.AddSecurityRequirement(new OpenApiSecurityRequirement { [scheme] = Array.Empty<string>() });
            });

            var app = builder.Build();

            // ===== Pipeline =====
            app.UseSwagger();
            app.UseSwaggerUI();
            app.UseAuthentication();
            app.UseAuthorization();

            app.MapGet("/", () => Results.Redirect("/swagger"));

            // ===== “Banco” em memória =====
            var veiculos = new List<Veiculo>();
            var nextId = 1;
            var admins = new Dictionary<string, string> { ["admin"] = "admin123" };

            string GerarToken(string user)
            {
                var claims = new[]
                {
                    new Claim(ClaimTypes.Name, user),
                    new Claim(ClaimTypes.Role, Roles.Admin)
                };
                var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
                var token = new JwtSecurityToken(
                    issuer: jwt["Issuer"], audience: jwt["Audience"],
                    claims: claims, expires: DateTime.UtcNow.AddHours(2),
                    signingCredentials: creds);
                return new JwtSecurityTokenHandler().WriteToken(token);
            }

            // ===== Auth =====
            app.MapPost("/auth/login", (LoginRequest r) =>
            {
                if (!admins.TryGetValue(r.Username, out var pass) || pass != r.Password)
                    return Results.Unauthorized();

                return Results.Ok(new { access_token = GerarToken(r.Username), token_type = "Bearer" });
            });

            // ===== Veículos (CRUD) =====
            app.MapGet("/veiculos", () => Results.Ok(veiculos));

            app.MapGet("/veiculos/{id:int}", (int id) =>
            {
                var v = veiculos.FirstOrDefault(x => x.Id == id);
                return v is null ? Results.NotFound() : Results.Ok(v);
            });

            app.MapPost("/veiculos", [Authorize(Roles = Roles.Admin)] (Veiculo body) =>
            {
                var novo = body with { Id = nextId++ };
                veiculos.Add(novo);
                return Results.Created($"/veiculos/{novo.Id}", novo);
            });

            app.MapPut("/veiculos/{id:int}", [Authorize(Roles = Roles.Admin)] (int id, Veiculo body) =>
            {
                var i = veiculos.FindIndex(v => v.Id == id);
                if (i < 0) return Results.NotFound();
                veiculos[i] = body with { Id = id };
                return Results.Ok(veiculos[i]);
            });

            app.MapDelete("/veiculos/{id:int}", [Authorize(Roles = Roles.Admin)] (int id) =>
            {
                var i = veiculos.FindIndex(v => v.Id == id);
                if (i < 0) return Results.NotFound();
                veiculos.RemoveAt(i);
                return Results.NoContent();
            });

            app.Run();
        }
    }
}
