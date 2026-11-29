#include <iostream>
#include <sodium.h>
#include <vector>
using namespace std;

int main(){
    if (sodium_init() < 0)
    {
        cerr<<"failed to initialize libsodium\n";
        return 1;
    }

    vector <unsigned char> publicKey(crypto_sign_PUBLICKEYBYTES);
    vector <unsigned char> secretKey(crypto_sign_ed25519_SECRETKEYBYTES);
    
    int flag = crypto_sign_keypair(publicKey.data(), secretKey.data());

    if (flag != 0)
    {
        cerr<<"Cannot generate the keypair\n";
        sodium_memzero(secretKey.data(), secretKey.size());
        return -1;
    }
    
    string trueMessage = "Hello!";


    vector <unsigned char> signature(crypto_sign_BYTES);

    int signFlag = crypto_sign_detached(signature.data(), nullptr
    , reinterpret_cast<const unsigned char*>(trueMessage.data()),
    trueMessage.size(), secretKey.data());

    if (signFlag == 0)
        cout<<"sign succesful\n";
    else
    {
        cout<<"Sign failed\n";
        sodium_memzero(secretKey.data(), secretKey.size());
        return -1;
    }

    
    int validationFlag = crypto_sign_verify_detached(
        signature.data(), reinterpret_cast<const unsigned char*>(trueMessage.data()),
        trueMessage.size(), publicKey.data()
    );

    if (validationFlag == 0)
        cout<< "Message verififed\n";

    else{
        cout<<"Message not verified\n";
        sodium_memzero(secretKey.data(), secretKey.size());
        return -1;
    }

    string oneOffMessage = "Hallo!";

    int tamperCheck = crypto_sign_verify_detached(signature.data(),
        reinterpret_cast<const unsigned char*>(oneOffMessage.data()),
        oneOffMessage.size(), publicKey.data());

// if tamperCheck returned 0 then it would be a false positive 
// crypto_sign_verify_detached returns 0 when the signature is valid, and anything else when it is not. 
// so when you check the original message, you should check for zero. but when talking about tampering, always check for non zero values.
    if (tamperCheck != 0)
    {
        cout<<"Passed tamper check";
    }
    else
    {
        cout<<"failed tamper check";
        sodium_memzero(secretKey.data(), secretKey.size());
        return -1;
    }
    sodium_memzero(secretKey.data(), secretKey.size());
    return 0;
}