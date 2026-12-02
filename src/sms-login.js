require("dotenv").config();
const readline = require("readline");
const { CloudAuthClient, FileTokenStore } = require("cloud189-sdk");
const { AppID, AccountType, ReturnURL, AUTH_URL } = require("cloud189-sdk/dist/const");
const { rsaEncrypt } = require("cloud189-sdk/dist/util");
const accounts = require("../accounts");
const { mask } = require("./utils");

const authClient = new CloudAuthClient();
const authHeaders = (loginForm) => ({
  lt: loginForm.lt,
  reqId: loginForm.reqId,
  Referer: AUTH_URL,
});

const askCode = () => new Promise((resolve) => {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  rl.question("请输入短信验证码: ", (code) => {
    rl.close();
    resolve(code.trim());
  });
});

const loginAccount = async (username, password, codeFromEnv) => {
  let mobile;
  try {
    return await authClient.loginByPassword(username, password);
  } catch (e) {
    const body = typeof e.response?.body === "string"
      ? JSON.parse(e.response.body)
      : e.response?.body;
    if (body?.result !== -133) throw e;
    mobile = body.mobile;
    console.log(`账号 ${mask(username, 3, 7)} 触发二次设备校验，验证码将发送至 ${body.showName}`);
  }

  const [encryptRes, loginForm] = await Promise.all([
    authClient.getEncrypt(),
    authClient.getLoginForm(),
  ]);
  const encrypt = encryptRes.data;

  const sendRes = await authClient.authRequest
    .post(`${AUTH_URL}/api/logbox/oauth2/sendSmsCodeForSecondAuth.do`, {
      headers: authHeaders(loginForm),
      form: { mobile, appKey: AppID },
    })
    .json();
  if (sendRes.result !== 0) throw new Error(sendRes.msg || "验证码发送失败");
  console.log("验证码已发送");

  const code = codeFromEnv || await askCode();
  const submitRes = await authClient.authRequest
    .post(`${AUTH_URL}/api/logbox/oauth2/submitForSecondAuth.do`, {
      headers: authHeaders(loginForm),
      form: {
        mobile,
        appKey: AppID,
        userName: `${encrypt.pre}${rsaEncrypt(encrypt.pubKey, username)}`,
        epd: `${encrypt.pre}${rsaEncrypt(encrypt.pubKey, code)}`,
        accountType: AccountType,
        returnUrl: encodeURIComponent(ReturnURL),
        isOauth2: false,
        cb_SaveName: 3,
        state: "",
        paramId: loginForm.paramId,
      },
    })
    .json();
  if (submitRes.result !== 0) throw new Error(submitRes.msg || "二次验证失败");

  return authClient.getSessionForPC({ redirectURL: submitRes.toUrl });
};

async function main() {
  for (let index = 0; index < accounts.length; index++) {
    const { userName, password } = accounts[index];
    const session = await loginAccount(userName, password, process.env[`TY_SMS_CODE_${index + 1}`]);
    await new FileTokenStore(`.token/${userName}.json`).update({
      accessToken: session.accessToken,
      refreshToken: session.refreshToken,
      expiresIn: Date.now() + 6 * 24 * 60 * 60 * 1000,
    });
    console.log(`账号 ${mask(userName, 3, 7)} 登录成功，token 已保存`);
  }
}

main().catch((e) => {
  console.error(e.response?.body || e.message);
  process.exit(1);
});
