import boto3
import json

def lambda_handler(event, context):
    print(f'GuardDuty finding received: {json.dumps(event)}')
 
    ec2 = boto3.client('ec2', region_name='ap-south-1')
    response = ec2.describe_iam_instance_profile_associations()
    associations = response['IamInstanceProfileAssociations']
    
    for assoc in associations:
        if assoc['State'] == 'associated':
            ec2.disassociate_iam_instance_profile(
                AssociationId=assoc['AssociationId']
            )
            print(f"[REMEDIATED] Removed IAM role from: {assoc['InstanceId']}")

    s3 = boto3.client('s3', region_name='ap-south-1')
    s3.put_public_access_block(
        Bucket='sec-lab-data',
        PublicAccessBlockConfiguration={
            'BlockPublicAcls': True,
            'IgnorePublicAcls': True,
            'BlockPublicPolicy': True,
            'RestrictPublicBuckets': True
        }
    )
    print('[REMEDIATED] S3 public access blocked')
    
    return {
        'status': 'Remediation complete',
        'actions': ['iam_role_detached', 's3_access_blocked'],
        'mttr': '< 30 seconds'
    }
