// sec_sitting: 开启 DDS Security 的坐饵参与者(T5 预认证攻击靶)
// 属性 wiring 复刻 tests/security/SingleParticipantWithSecurity 模式
#include <dds/DCPS/Service_Participant.h>
#include <dds/DCPS/Marked_Default_Qos.h>
#include <dds/DCPS/security/framework/Properties.h>
#include <dds/Version.h>
#include <ace/OS_NS_unistd.h>
#include <iostream>

static void append(DDS::PropertySeq& props, const char* name, const char* value, bool propagate = false)
{
  const DDS::Property_t prop = {name, value, propagate};
  const unsigned int len = props.length();
  props.length(len + 1);
  props[len] = prop;
}

int main(int argc, char* argv[])
{
  try {
    DDS::DomainParticipantFactory_var dpf = TheParticipantFactoryWithArgs(argc, argv);
    DDS::DomainParticipantQos qos;
    dpf->get_default_participant_qos(qos);
    append(qos.property.value, DDS::Security::Properties::AuthIdentityCA,
           "file:certs/identity/identity_ca_cert.pem");
    append(qos.property.value, DDS::Security::Properties::AuthIdentityCertificate,
           "file:certs/identity/test_participant_01_cert.pem");
    append(qos.property.value, DDS::Security::Properties::AuthPrivateKey,
           "file:certs/identity/test_participant_01_private_key.pem");
    append(qos.property.value, DDS::Security::Properties::AccessPermissionsCA,
           "file:certs/permissions/permissions_ca_cert.pem");
    append(qos.property.value, DDS::Security::Properties::AccessGovernance,
           "file:./governance_signed.p7s");
    append(qos.property.value, DDS::Security::Properties::AccessPermissions,
           "file:./permissions_1_signed.p7s");
    DDS::DomainParticipant_var dp = dpf->create_participant(4, qos, nullptr, 0);
    if (!dp) { std::cerr << "create_participant(安全启用)失败" << std::endl; return 1; }
    std::cout << "安全参与者就绪 domain 4, 静坐 1800s" << std::endl;
    ACE_OS::sleep(1800);
    return 0;
  } catch (const CORBA::Exception& e) {
    std::cerr << "异常: " << e << std::endl; return 1;
  }
}
