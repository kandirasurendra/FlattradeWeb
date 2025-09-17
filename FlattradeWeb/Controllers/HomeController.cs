using System.Diagnostics;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Web;
using FlattradeWeb.Models;
using Microsoft.AspNetCore.Mvc;
using Newtonsoft.Json.Linq;
using OtpNet;
using OptionEdge.API.FlatTrade;
using OptionEdge.API.FlatTrade.Records;

namespace FlattradeWeb.Controllers
{
    public class HomeController : Controller
    {

        // Variables
        string APIKEY = "c228dd3816204f628b928c80706f2c9c";
        string secretKey = "2025.d9a95eba191c4ab0bb674a792787baabe9a6ed68bb1f5154";
        string totp_key = "I35JR3G26H6657FK5CA34X3M43S6G426";
        string password = "Raunak@2025";
        string userid = "FZ07671";
     //   string sid = "f9bf9c30b8621d3487bc8bb7ad984c30c92843ea60a0e8519600fa6b00b21d7d";


        // Use a single HttpClient instance for the entire application lifetime.
        private static readonly HttpClient client = new HttpClient();

        private readonly ILogger<HomeController> _logger;

        public HomeController(ILogger<HomeController> logger)
        {
            _logger = logger;
        }


        public async Task<IActionResult> Index() {
            using var httpClient = new HttpClient();
            var loggerFactory = LoggerFactory.Create(builder => builder.AddConsole());
            var logger = loggerFactory.CreateLogger<AuthService>();

            var authService = new AuthService(httpClient, logger);

                var token = await authService.GetAuthCodeAsync(userid,password,totp_key, APIKEY, secretKey);
               
                ViewBag.user = userid;
                ViewBag.token = token;


            return View("index"); 

        }

        public async Task<IActionResult> Index1()
        {
            string passwordEncrypted = GetSha256(password);

          

            var totp = new Totp(Base32Encoding.ToBytes(totp_key));
            var otp = totp.ComputeTotp();

            using (HttpClient client = new HttpClient())
            {

                // Set common headers for all requests
                client.DefaultRequestHeaders.Accept.Clear();
                client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                client.DefaultRequestHeaders.Add("Referer", "https://auth.flattrade.in/");

                // Step 1: Get the Session ID (SID)
                // Step 1: Auth request
                var payload = new
                {
                    UserName = userid,
                    Password = passwordEncrypted,
                    PAN_DOB = otp,
                    App = "",
                    ClientID = "",
                    Key = "",
                    APIKey = APIKEY
                };
                var sessionResponse = await client.PostAsync("https://authapi.flattrade.in/auth/session", new StringContent(Newtonsoft.Json.JsonConvert.SerializeObject(payload), Encoding.UTF8, "application/json"));
                sessionResponse.EnsureSuccessStatusCode();
                var sid = await sessionResponse.Content.ReadAsStringAsync();
                Console.WriteLine($"Session ID: {sid}");


                // Step 1: Auth request
                var payload1 = new
                {
                    UserName = userid,
                    Password = passwordEncrypted,
                    PAN_DOB = otp,
                    App = "",
                    ClientID = "",
                    Key = "",
                    APIKey = APIKEY,
                    Sid = sid
                };

                var res1 = await client.PostAsync(
                    "https://authapi.flattrade.in/ftauth",
                    new StringContent(Newtonsoft.Json.JsonConvert.SerializeObject(payload1), Encoding.UTF8, "application/json")
                );

                string response1 = await res1.Content.ReadAsStringAsync();
                var json1 = JObject.Parse(response1);

                // Extract request code
                var redirectUrl = json1["RedirectURL"].ToString();
                var query = HttpUtility.ParseQueryString(new Uri(redirectUrl).Query);
                string reqCode = query["code"];

                // Step 2: Generate api_secret
                string api_secret_raw = APIKEY + reqCode + secretKey;
                string api_secret = GetSha256(api_secret_raw);

                var payload2 = new
                {
                    api_key = APIKEY,
                    request_code = reqCode,
                    api_secret = api_secret
                };

                var res2 = await client.PostAsync(
                    "https://authapi.flattrade.in/trade/apitoken",
                    new StringContent(Newtonsoft.Json.JsonConvert.SerializeObject(payload2), Encoding.UTF8, "application/json")
                );

                string response2 = await res2.Content.ReadAsStringAsync();
                var json2 = JObject.Parse(response2);

                string token = json2["token"].ToString();
                ViewBag.user = userid;
                ViewBag.token = token;
            }
            return View();
        }

        private string GetSha256(string input)
        {
            using (SHA256 sha256 = SHA256.Create())
            {
                var bytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(input));
                return BitConverter.ToString(bytes).Replace("-", "").ToLower();
            }
        }

        public IActionResult Privacy()
        {
            return View();
        }

        [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
        public IActionResult Error()
        {
            return View(new ErrorViewModel { RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier });
        }
    }
}
